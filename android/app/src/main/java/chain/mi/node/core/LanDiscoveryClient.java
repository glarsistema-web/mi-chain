package chain.mi.node.core;

import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Zero-config LAN encrypted peer discovery matching discovery.js.
 * Joins multicast 239.255.77.88:41234 explicitly on every non-VPN IPv4 interface
 * (wlan0, eth0, etc.) AND receives subnet UDP broadcasts on port 41234.
 */
public final class LanDiscoveryClient {
    public static final String MULTICAST_GROUP = "239.255.77.88";
    public static final int MULTICAST_PORT = 41234;
    private static final long MAX_AGE_MS = 120_000L;

    public interface BeaconListener {
        void onBeaconVerified(String wssUrl, String tlsCertSha256, String nodeId, long chainHeight, boolean relayCapable);
    }

    public interface DiagnosticListener {
        void onDiscoveryStatus(String message);
    }

    private final ChainCore chain;
    private final String selfNodeId;
    private final BeaconListener listener;
    private final DiagnosticListener diagListener;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile MulticastSocket socket;
    private volatile Thread thread;

    public LanDiscoveryClient(ChainCore chain, String selfNodeId, BeaconListener listener) {
        this(chain, selfNodeId, listener, null);
    }

    public LanDiscoveryClient(ChainCore chain, String selfNodeId, BeaconListener listener, DiagnosticListener diagListener) {
        this.chain = chain;
        this.selfNodeId = selfNodeId;
        this.listener = listener;
        this.diagListener = diagListener;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) return;
        thread = new Thread(this::listenLoop, "mi-chain-lan-discovery");
        thread.setDaemon(true);
        thread.start();
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) return;
        MulticastSocket s = socket;
        if (s != null) {
            try {
                s.close();
            } catch (Exception ignored) {
            }
        }
        if (thread != null) thread.interrupt();
    }

    private void emitDiag(String msg) {
        if (diagListener != null) diagListener.onDiscoveryStatus(msg);
    }

    private void listenLoop() {
        try {
            MulticastSocket ms = new MulticastSocket(null);
            ms.setReuseAddress(true);
            ms.bind(new InetSocketAddress("0.0.0.0", MULTICAST_PORT));
            this.socket = ms;

            InetAddress group = InetAddress.getByName(MULTICAST_GROUP);
            InetSocketAddress groupSockAddr = new InetSocketAddress(group, MULTICAST_PORT);
            int joined = 0;
            try {
                Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
                while (ifaces != null && ifaces.hasMoreElements()) {
                    NetworkInterface ni = ifaces.nextElement();
                    if (!ni.isUp() || ni.isLoopback() || !ni.supportsMulticast()) continue;
                    String niName = ni.getName() != null ? ni.getName().toLowerCase() : "";
                    // Skip VPN tunnel interfaces so multicast binds directly to Wi-Fi / Ethernet.
                    if (niName.startsWith("tun") || niName.startsWith("ppp")) continue;
                    try {
                        ms.joinGroup(groupSockAddr, ni);
                        joined++;
                    } catch (Exception ignored) {
                    }
                }
            } catch (Exception ignored) {
            }
            if (joined == 0) {
                try {
                    ms.joinGroup(group);
                    joined = 1;
                } catch (Exception ignored) {
                }
            }

            emitDiag("Escuchando Wi-Fi (UDP 41234, interfaces=" + joined + ")");
            ms.setSoTimeout(3_000);
            byte[] buf = new byte[4096];
            while (running.get()) {
                try {
                    DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                    ms.receive(pkt);
                    String senderIp = pkt.getAddress() != null ? pkt.getAddress().getHostAddress() : "";
                    if (!isLanIpv4(senderIp)) continue;
                    String json = new String(pkt.getData(), pkt.getOffset(), pkt.getLength(), StandardCharsets.UTF_8);
                    Map<String, Object> msg = JsonCodec.parseObject(json);
                    verifyAndNotify(msg, senderIp);
                } catch (java.net.SocketTimeoutException ignored) {
                } catch (Exception ignored) {
                }
            }
        } catch (Exception e) {
            emitDiag("Error escucha Wi-Fi: " + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()));
        }
    }

    public boolean verifyAndNotify(Map<String, Object> msg, String senderIp) {
        if (msg == null) return false;
        if (!"MI_CHAIN_BEACON".equals(JsonCodec.getString(msg, "type", ""))) return false;
        if (!ChainCore.PROTOCOL_VERSION.equals(JsonCodec.getString(msg, "protocol", ""))) return false;
        if (!chain.networkId.equals(JsonCodec.getString(msg, "networkId", ""))) return false;
        if (!chain.genesisHash.equals(JsonCodec.getString(msg, "genesisHash", ""))) return false;
        if (JsonCodec.getLong(msg, "difficulty", -1L) != chain.difficulty) return false;
        if (JsonCodec.getLong(msg, "minBlockIntervalMs", -1L) != chain.minBlockIntervalMs) return false;

        String pub = JsonCodec.getString(msg, "publicKey", null);
        String nid = JsonCodec.getString(msg, "nodeId", null);
        String sig = JsonCodec.getString(msg, "signature", null);
        String certPin = JsonCodec.getString(msg, "tlsCertSha256", null);
        int tlsPort = JsonCodec.getInt(msg, "tlsPort", -1);
        long ts = JsonCodec.getLong(msg, "timestamp", 0L);

        if (!CryptoUtil.isValidPublicKey(pub) || nid == null || !nid.equals(CryptoUtil.deriveNodeId(pub))) return false;
        if (nid.equals(selfNodeId)) return false;
        if (tlsPort <= 0 || tlsPort > 65535 || !CryptoUtil.isHash64(certPin)) return false;
        if (Math.abs(System.currentTimeMillis() - ts) > MAX_AGE_MS) return false;

        Map<String, Object> signingBody = JsonCodec.obj();
        signingBody.put("type", JsonCodec.getString(msg, "type", ""));
        signingBody.put("protocol", JsonCodec.getString(msg, "protocol", ""));
        signingBody.put("nodeId", nid);
        signingBody.put("networkId", JsonCodec.getString(msg, "networkId", ""));
        signingBody.put("genesisHash", JsonCodec.getString(msg, "genesisHash", ""));
        signingBody.put("difficulty", JsonCodec.getLong(msg, "difficulty", 0L));
        signingBody.put("minBlockIntervalMs", JsonCodec.getLong(msg, "minBlockIntervalMs", 0L));
        signingBody.put("tlsPort", (long) tlsPort);
        signingBody.put("tlsCertSha256", certPin);
        signingBody.put("relayCapable", JsonCodec.getBoolean(msg, "relayCapable", false));
        signingBody.put("vpsRole", JsonCodec.getString(msg, "vpsRole", "CLIENT"));
        signingBody.put("chainHeight", JsonCodec.getLong(msg, "chainHeight", 0L));
        signingBody.put("timestamp", ts);

        if (!CryptoUtil.verifySignature(pub, signingBody, sig)) return false;

        if (listener != null) {
            listener.onBeaconVerified(
                    "wss://" + senderIp + ":" + tlsPort,
                    certPin.toLowerCase(),
                    nid,
                    JsonCodec.getLong(msg, "chainHeight", 0L),
                    JsonCodec.getBoolean(msg, "relayCapable", false)
            );
        }
        return true;
    }

    private static boolean isLanIpv4(String ip) {
        if (ip == null) return false;
        String[] p = ip.split("\\.");
        if (p.length != 4) return false;
        try {
            int a = Integer.parseInt(p[0]);
            int b = Integer.parseInt(p[1]);
            return a == 10
                    || (a == 192 && b == 168)
                    || (a == 172 && b >= 16 && b <= 31)
                    || (a == 100 && b >= 64 && b <= 127)
                    || a == 127;
        } catch (NumberFormatException ignored) {
            return false;
        }
    }
}
