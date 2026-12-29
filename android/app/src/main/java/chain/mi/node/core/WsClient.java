package chain.mi.node.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Minimal, pure-Java RFC 6455 masked WebSocket client supporting ws:// and wss://
 * with a SocketProtector hook for Android VpnService.protect(socket).
 */
public final class WsClient {
    public static final int MAX_PAYLOAD_BYTES = 5 * 1024 * 1024;
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-95AB0DC5B95B";

    public interface SocketProtector {
        boolean protect(Socket socket);
    }

    public interface Listener {
        void onText(String text);
        void onPong(byte[] payload);
        void onClose(String reason);
    }

    private final URI uri;
    private final SocketProtector protector;
    private final Listener listener;
    private final String pinnedCertSha256;
    private final Object writeLock = new Object();
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final ExecutorService writeExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "mi-chain-ws-writer");
        t.setDaemon(true);
        return t;
    });
    private volatile Socket socket;
    private volatile OutputStream out;
    private volatile Thread readerThread;

    public WsClient(String url, SocketProtector protector, Listener listener) {
        this(url, protector, null, listener);
    }

    public WsClient(String url, SocketProtector protector, String pinnedCertSha256, Listener listener) {
        this.uri = URI.create(url);
        this.protector = protector;
        this.pinnedCertSha256 = (pinnedCertSha256 != null && CryptoUtil.isHash64(pinnedCertSha256.toLowerCase()))
                ? pinnedCertSha256.toLowerCase()
                : null;
        this.listener = listener;
    }

    public void connect(int timeoutMs) throws IOException {
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "";
        boolean secure = "wss".equals(scheme);
        if (!secure && !"ws".equals(scheme)) {
            throw new IOException("Unsupported WebSocket scheme: " + scheme);
        }
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new IOException("Missing WebSocket host");
        }
        int port = uri.getPort() > 0 ? uri.getPort() : (secure ? 443 : 80);
        String path = (uri.getRawPath() == null || uri.getRawPath().isEmpty()) ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            path = path + "?" + uri.getRawQuery();
        }

        Socket plain = new Socket();
        if (protector != null) {
            protector.protect(plain);
        }
        plain.connect(new InetSocketAddress(host, port), timeoutMs);
        plain.setSoTimeout(30_000);
        plain.setTcpNoDelay(true);

        Socket active = plain;
        if (secure) {
            SSLSocketFactory sf = buildSslSocketFactory(pinnedCertSha256);
            SSLSocket ssl = (SSLSocket) sf.createSocket(plain, host, port, true);
            ssl.startHandshake();
            active = ssl;
        }
        this.socket = active;
        this.out = active.getOutputStream();
        BufferedInputStream in = new BufferedInputStream(active.getInputStream());

        String key = Base64.getEncoder().encodeToString(CryptoUtil.randomBytes(16));
        String hostHeader = (host.contains(":") && !host.startsWith("["))
                ? "[" + host + "]:" + port
                : host + ":" + port;
        String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + hostHeader + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + key + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        synchronized (writeLock) {
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }

        String headers = readHttpHeaders(in);
        String[] lines = headers.split("\r\n");
        if (lines.length == 0 || !lines[0].contains(" 101")) {
            close("HTTP upgrade failed: " + (lines.length > 0 ? lines[0] : "empty"));
            throw new IOException("WebSocket upgrade rejected");
        }
        String expectedAccept = computeAccept(key);
        boolean acceptOk = false;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0 && lines[i].substring(0, colon).trim().equalsIgnoreCase("Sec-WebSocket-Accept")) {
                acceptOk = expectedAccept.equals(lines[i].substring(colon + 1).trim());
                break;
            }
        }
        if (!acceptOk) {
            close("Invalid Sec-WebSocket-Accept");
            throw new IOException("Invalid Sec-WebSocket-Accept header");
        }

        active.setSoTimeout(0);
        readerThread = new Thread(() -> readLoop(in), "mi-chain-ws-reader");
        readerThread.setDaemon(true);
        readerThread.start();
    }

    public boolean sendText(String text) {
        return sendFrame(0x01, text.getBytes(StandardCharsets.UTF_8));
    }

    public boolean sendPing(byte[] payload) {
        return sendFrame(0x09, payload != null ? payload : new byte[0]);
    }

    public boolean isOpen() {
        Socket s = socket;
        return !closed.get() && s != null && !s.isClosed();
    }

    public void close(String reason) {
        if (!closed.compareAndSet(false, true)) return;
        writeExec.shutdownNow();
        try {
            OutputStream o = out;
            if (o != null && androidSafeCanWriteHere()) {
                sendFrameRaw(o, 0x08, new byte[]{0x03, (byte) 0xE8});
            }
        } catch (Exception ignored) {
        }
        try {
            Socket s = socket;
            if (s != null) s.close();
        } catch (Exception ignored) {
        }
        if (listener != null) {
            listener.onClose(reason != null ? reason : "closed");
        }
    }

    private static boolean androidSafeCanWriteHere() {
        Thread cur = Thread.currentThread();
        return !"main".equalsIgnoreCase(cur.getName());
    }

    private boolean sendFrame(int opcode, byte[] payload) {
        if (closed.get() || writeExec.isShutdown()) return false;
        OutputStream o = out;
        if (o == null) return false;
        try {
            writeExec.execute(() -> {
                if (closed.get()) return;
                OutputStream stream = out;
                if (stream == null) return;
                try {
                    sendFrameRaw(stream, opcode, payload);
                } catch (IOException e) {
                    close(e.getMessage());
                }
            });
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void sendFrameRaw(OutputStream o, int opcode, byte[] payload) throws IOException {
        byte[] mask = CryptoUtil.randomBytes(4);
        int len = payload.length;
        ByteArrayOutputStream frame = new ByteArrayOutputStream(len + 14);
        frame.write(0x80 | (opcode & 0x0F));
        if (len <= 125) {
            frame.write(0x80 | len);
        } else if (len <= 65535) {
            frame.write(0x80 | 126);
            frame.write((len >>> 8) & 0xFF);
            frame.write(len & 0xFF);
        } else {
            frame.write(0x80 | 127);
            long l = len;
            for (int i = 7; i >= 0; i--) {
                frame.write((int) ((l >>> (i * 8)) & 0xFF));
            }
        }
        frame.write(mask, 0, 4);
        for (int i = 0; i < len; i++) {
            frame.write(payload[i] ^ mask[i & 3]);
        }
        byte[] bytes = frame.toByteArray();
        synchronized (writeLock) {
            o.write(bytes);
            o.flush();
        }
    }

    private void readLoop(InputStream in) {
        ByteArrayOutputStream fragBuf = null;
        int fragOpcode = 0;
        try {
            while (!closed.get()) {
                int b0 = in.read();
                if (b0 < 0) break;
                int b1 = in.read();
                if (b1 < 0) break;

                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long len = b1 & 0x7F;
                if (len == 126) {
                    len = ((readByte(in) << 8) | readByte(in));
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) {
                        len = (len << 8) | readByte(in);
                    }
                }
                if (len < 0 || len > MAX_PAYLOAD_BYTES) {
                    close("Frame too large");
                    return;
                }
                byte[] mask = null;
                if (masked) {
                    mask = readExact(in, 4);
                }
                byte[] data = readExact(in, (int) len);
                if (masked) {
                    for (int i = 0; i < data.length; i++) {
                        data[i] ^= mask[i & 3];
                    }
                }

                if (opcode == 0x08) {
                    close("Peer sent CLOSE");
                    return;
                } else if (opcode == 0x09) {
                    sendFrame(0x0A, data);
                } else if (opcode == 0x0A) {
                    if (listener != null) listener.onPong(data);
                } else if (opcode == 0x00) {
                    if (fragBuf == null) {
                        close("Unexpected continuation frame");
                        return;
                    }
                    if (fragBuf.size() + data.length > MAX_PAYLOAD_BYTES) {
                        close("Fragmented payload too large");
                        return;
                    }
                    fragBuf.write(data, 0, data.length);
                    if (fin) {
                        byte[] complete = fragBuf.toByteArray();
                        int op = fragOpcode;
                        fragBuf = null;
                        if (op == 0x01 && listener != null) {
                            listener.onText(new String(complete, StandardCharsets.UTF_8));
                        }
                    }
                } else if (opcode == 0x01 || opcode == 0x02) {
                    if (fin) {
                        if (opcode == 0x01 && listener != null) {
                            listener.onText(new String(data, StandardCharsets.UTF_8));
                        }
                    } else {
                        fragOpcode = opcode;
                        fragBuf = new ByteArrayOutputStream(data.length);
                        fragBuf.write(data, 0, data.length);
                    }
                }
            }
        } catch (IOException e) {
            close(e.getMessage());
            return;
        }
        close("EOF");
    }

    private static String readHttpHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int state = 0;
        while (out.size() < 16384) {
            int b = in.read();
            if (b < 0) throw new EOFException("EOF during WS handshake");
            out.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
            if (state == 4) {
                return new String(out.toByteArray(), StandardCharsets.US_ASCII);
            }
        }
        throw new IOException("HTTP header too large");
    }

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) throw new EOFException("Unexpected EOF");
        return b;
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new EOFException("Unexpected EOF");
            off += n;
        }
        return buf;
    }

    private static SSLSocketFactory buildSslSocketFactory(String expectedSha256) throws IOException {
        if (expectedSha256 == null) {
            return (SSLSocketFactory) SSLSocketFactory.getDefault();
        }
        try {
            TrustManager[] tms = new TrustManager[]{
                    new X509TrustManager() {
                        @Override
                        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                            throw new CertificateException("Client auth not supported");
                        }

                        @Override
                        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                            if (chain == null || chain.length == 0) {
                                throw new CertificateException("Empty server certificate chain");
                            }
                            String actual = CryptoUtil.sha256Hex(chain[0].getEncoded());
                            if (!expectedSha256.equals(actual)) {
                                throw new CertificateException("TLS cert SHA-256 pin mismatch");
                            }
                        }

                        @Override
                        public X509Certificate[] getAcceptedIssuers() {
                            return new X509Certificate[0];
                        }
                    }
            };
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tms, null);
            return ctx.getSocketFactory();
        } catch (Exception e) {
            throw new IOException("Failed to initialize pinned TLS context", e);
        }
    }

    private static String computeAccept(String key) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            return Base64.getEncoder().encodeToString(
                    md.digest((key + WS_GUID).getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }
}
