package chain.mi.node;

import chain.mi.node.core.TunPacketCodec;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lightweight userspace TCP-to-local-HTTP bridge for Android VpnService (no root required).
 * Translates TCP port 80 connections destined for virtual IP 10.255.255.10 into loopback
 * connections to 127.0.0.1:<localGatewayPort>, preserving Host: *.chain.
 * Port 443 receives an immediate TCP RST so browsers fall back quickly to http://*.chain.
 */
public final class TunTcpBridge {
    private static final int MAX_SESSIONS = 32;
    private static final int MAX_SEGMENT = 1200;
    private static final AtomicLong SEQ_SEED = new AtomicLong(0x10420001L);

    public interface PacketWriter {
        void writePacket(byte[] ipv4Packet);
    }

    private static final class Session {
        final String key;
        final int clientIp;
        final int clientPort;
        final int serverIp;
        final int serverPort;
        final Object lock = new Object();
        long serverSeq;
        long clientNextSeq;
        Socket socket;
        OutputStream out;
        volatile boolean closed = false;

        Session(String key, int clientIp, int clientPort, int serverIp, int serverPort, long clientIsn) {
            this.key = key;
            this.clientIp = clientIp;
            this.clientPort = clientPort;
            this.serverIp = serverIp;
            this.serverPort = serverPort;
            this.serverSeq = SEQ_SEED.getAndAdd(0x10000L) & 0xFFFFFFFFL;
            this.clientNextSeq = (clientIsn + 1L) & 0xFFFFFFFFL;
        }
    }

    private final int virtualIpInt;
    private final int localGatewayPort;
    private final PacketWriter writer;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final ExecutorService pool = Executors.newCachedThreadPool();

    public TunTcpBridge(String virtualIp, int localGatewayPort, PacketWriter writer) {
        this.virtualIpInt = TunPacketCodec.parseIpv4Int(virtualIp);
        this.localGatewayPort = localGatewayPort;
        this.writer = writer;
    }

    public boolean handlesDestination(int dstIp) {
        return dstIp == virtualIpInt;
    }

    public void handlePacket(TunPacketCodec.Ipv4Packet ip, TunPacketCodec.TcpSegment tcp) {
        if (tcp.dstPort != 80) {
            // Fast-fail HTTPS (443) or other ports with RST so browsers drop cleanly to http://*.chain.
            if ((tcp.flags & TunPacketCodec.TCP_RST) == 0) {
                long ack = (tcp.seq + Math.max(1, tcp.payload.length)) & 0xFFFFFFFFL;
                sendTcp(ip.dstIp, ip.srcIp, tcp.dstPort, tcp.srcPort, tcp.ack, ack,
                        TunPacketCodec.TCP_RST | TunPacketCodec.TCP_ACK, null);
            }
            return;
        }

        String key = ip.srcIp + ":" + tcp.srcPort + "->" + ip.dstIp + ":" + tcp.dstPort;
        boolean syn = (tcp.flags & TunPacketCodec.TCP_SYN) != 0;
        boolean rst = (tcp.flags & TunPacketCodec.TCP_RST) != 0;
        boolean fin = (tcp.flags & TunPacketCodec.TCP_FIN) != 0;

        if (rst) {
            Session s = sessions.remove(key);
            if (s != null) closeSession(s, false);
            return;
        }

        if (syn) {
            if (sessions.size() >= MAX_SESSIONS) {
                sendTcp(ip.dstIp, ip.srcIp, tcp.dstPort, tcp.srcPort, 0L, (tcp.seq + 1L) & 0xFFFFFFFFL,
                        TunPacketCodec.TCP_RST | TunPacketCodec.TCP_ACK, null);
                return;
            }
            Session s = new Session(key, ip.srcIp, tcp.srcPort, ip.dstIp, tcp.dstPort, tcp.seq);
            Session old = sessions.put(key, s);
            if (old != null) closeSession(old, false);

            long synAckSeq;
            long ackNum;
            synchronized (s.lock) {
                synAckSeq = s.serverSeq;
                s.serverSeq = (s.serverSeq + 1L) & 0xFFFFFFFFL;
                ackNum = s.clientNextSeq;
            }
            sendTcp(s.serverIp, s.clientIp, s.serverPort, s.clientPort, synAckSeq, ackNum,
                    TunPacketCodec.TCP_SYN | TunPacketCodec.TCP_ACK, null);

            pool.execute(() -> connectAndPump(s));
            return;
        }

        Session s = sessions.get(key);
        if (s == null) return;

        if (tcp.payload.length > 0) {
            synchronized (s.lock) {
                if (tcp.seq == s.clientNextSeq) {
                    s.clientNextSeq = (s.clientNextSeq + tcp.payload.length) & 0xFFFFFFFFL;
                    try {
                        if (s.out != null) {
                            s.out.write(tcp.payload);
                            s.out.flush();
                        }
                    } catch (IOException e) {
                        closeSession(s, true);
                        return;
                    }
                }
                sendTcp(s.serverIp, s.clientIp, s.serverPort, s.clientPort,
                        s.serverSeq, s.clientNextSeq, TunPacketCodec.TCP_ACK, null);
            }
        }

        if (fin) {
            synchronized (s.lock) {
                s.clientNextSeq = (s.clientNextSeq + 1L) & 0xFFFFFFFFL;
                sendTcp(s.serverIp, s.clientIp, s.serverPort, s.clientPort,
                        s.serverSeq, s.clientNextSeq, TunPacketCodec.TCP_ACK, null);
            }
            closeSession(s, false);
        }
    }

    private void connectAndPump(Session s) {
        try {
            Socket sock = new Socket();
            sock.connect(new InetSocketAddress("127.0.0.1", localGatewayPort), 5_000);
            sock.setSoTimeout(15_000);
            synchronized (s.lock) {
                if (s.closed) {
                    sock.close();
                    return;
                }
                s.socket = sock;
                s.out = sock.getOutputStream();
            }

            InputStream in = sock.getInputStream();
            byte[] buf = new byte[MAX_SEGMENT];
            int n;
            while (!s.closed && (n = in.read(buf)) >= 0) {
                if (n == 0) continue;
                byte[] chunk = new byte[n];
                System.arraycopy(buf, 0, chunk, 0, n);
                synchronized (s.lock) {
                    if (s.closed) break;
                    long seq = s.serverSeq;
                    s.serverSeq = (s.serverSeq + n) & 0xFFFFFFFFL;
                    sendTcp(s.serverIp, s.clientIp, s.serverPort, s.clientPort,
                            seq, s.clientNextSeq, TunPacketCodec.TCP_PSH | TunPacketCodec.TCP_ACK, chunk);
                }
            }
            closeSession(s, true);
        } catch (IOException ignored) {
            closeSession(s, true);
        } finally {
            sessions.remove(s.key, s);
        }
    }

    private void closeSession(Session s, boolean sendFin) {
        synchronized (s.lock) {
            if (s.closed) return;
            s.closed = true;
            if (sendFin) {
                long finSeq = s.serverSeq;
                s.serverSeq = (s.serverSeq + 1L) & 0xFFFFFFFFL;
                sendTcp(s.serverIp, s.clientIp, s.serverPort, s.clientPort,
                        finSeq, s.clientNextSeq, TunPacketCodec.TCP_FIN | TunPacketCodec.TCP_ACK, null);
            }
            try {
                if (s.socket != null) s.socket.close();
            } catch (IOException ignored) {
            }
        }
        sessions.remove(s.key, s);
    }

    public void closeAll() {
        for (Session s : sessions.values()) {
            closeSession(s, false);
        }
        sessions.clear();
        pool.shutdownNow();
    }

    private void sendTcp(int srcIp, int dstIp, int srcPort, int dstPort,
                         long seq, long ack, int flags, byte[] payload) {
        byte[] pkt = TunPacketCodec.buildTcpIpv4Packet(
                srcIp, dstIp, srcPort, dstPort, seq, ack, flags, 65535, payload);
        writer.writePacket(pkt);
    }
}
