package chain.mi.node;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import chain.mi.node.core.ChainCore;
import chain.mi.node.core.DnsCodec;
import chain.mi.node.core.HybridModePolicy;
import chain.mi.node.core.JoinToken;
import chain.mi.node.core.LanDiscoveryClient;
import chain.mi.node.core.LocalGatewayServer;
import chain.mi.node.core.P2PNodeEngine;
import chain.mi.node.core.SeedListFetcher;
import chain.mi.node.core.TunPacketCodec;
import chain.mi.node.core.Wallet;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Local VpnService (no root) with persistent chain/header/name storage,
 * live ACTION_RECONNECT config reload, and charging/Wi-Fi hybrid switching.
 */
public final class MiChainVpnService extends VpnService {
    public static final String ACTION_START = "chain.mi.node.ACTION_START";
    public static final String ACTION_STOP = "chain.mi.node.ACTION_STOP";
    public static final String ACTION_RECONNECT = "chain.mi.node.ACTION_RECONNECT";
    public static final String ACTION_SET_MODE = "chain.mi.node.ACTION_SET_MODE";
    public static final String PREFS_NAME = "mi_chain_prefs";
    public static final String KEY_PAIRING_TOKEN = "pairing_token";
    public static final String KEY_HYBRID_MODE = "hybrid_mode";

    /**
     * Built-in encrypted TLS seed list (wss:// or chain:// tokens).
     * Populate when a public Mi-Chain relay/seed domain with TLS is live so
     * fresh installs auto-connect with zero user configuration.
     */
    private static final String[] DEFAULT_ENCRYPTED_SEEDS = new String[]{};

    public static final String TUN_CLIENT_IP = "10.255.255.1";
    public static final String TUN_DNS_IP = "10.255.255.2";
    public static final String VIRTUAL_GATEWAY_IP = "10.255.255.10";
    private static final String UPSTREAM_DNS_PRIMARY = "1.1.1.1";
    private static final String UPSTREAM_DNS_FALLBACK = "8.8.8.8";
    private static final int UPSTREAM_DNS_TIMEOUT_MS = 800;
    private static final int DNS_CACHE_MAX_ENTRIES = 512;
    private static final long DNS_CACHE_TTL_OK_MS = 60_000L;
    private static final long DNS_CACHE_TTL_NX_MS = 10_000L;
    private static final String CHANNEL_ID = "mi_chain_vpn";
    private static final int NOTIF_ID = 4001;

    private static final class DnsCacheEntry {
        final byte[] wire;
        final long expiresAtMs;

        DnsCacheEntry(byte[] wire, long expiresAtMs) {
            this.wire = wire;
            this.expiresAtMs = expiresAtMs;
        }
    }

    public static volatile boolean isRunning = false;
    public static volatile int activeGatewayPort = 4001;
    public static volatile Map<String, Object> activeSnapshot = null;
    public static volatile Wallet activeWallet = null;
    public static volatile P2PNodeEngine activeEngine = null;

    private final AtomicBoolean stopping = new AtomicBoolean(false);
    private final Object tunWriteLock = new Object();
    private volatile ParcelFileDescriptor tunInterface;
    private volatile FileOutputStream tunOut;
    private volatile P2PNodeEngine engine;
    private volatile LocalGatewayServer gateway;
    private volatile TunTcpBridge tcpBridge;
    private volatile LanDiscoveryClient lanDiscovery;
    private volatile WifiManager.MulticastLock multicastLock;
    private ExecutorService dnsPool;
    private ExecutorService persistPool;
    private Thread tunReaderThread;
    private BroadcastReceiver batteryReceiver;
    private ConnectivityManager.NetworkCallback networkCallback;
    private volatile Network underlyingNetwork;
    private final List<String> upstreamDnsServers = new CopyOnWriteArrayList<>();
    private final LinkedHashMap<String, DnsCacheEntry> dnsCache = new LinkedHashMap<>(128, 0.75f, true);
    private int dnsIpInt;
    private long lastNotifUpdateMs = 0L;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopAll();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_SET_MODE.equals(action) && isRunning && engine != null) {
            applyModeOnlyAsync();
            return START_STICKY;
        }
        if (ACTION_RECONNECT.equals(action) && isRunning && engine != null) {
            new Thread(this::applyPrefsToRunningEngine, "mi-chain-apply-prefs").start();
            return START_STICKY;
        }
        if (!isRunning) {
            startAll();
        } else if (engine != null) {
            applyModeOnlyAsync();
        }
        return START_STICKY;
    }

    private void applyModeOnlyAsync() {
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        String hybridMode = prefs.getString(KEY_HYBRID_MODE, HybridModePolicy.MODE_AUTO);
        new Thread(() -> {
            P2PNodeEngine eng = this.engine;
            if (eng == null) return;
            eng.updateHybridState(HybridModePolicy.PROFILE_MOBILE, hybridMode, detectCharging(), detectNetworkType());
            refreshStatus();
        }, "mi-chain-set-mode").start();
    }

    @Override
    public void onDestroy() {
        stopAll();
        super.onDestroy();
    }

    private void applyPrefsToRunningEngine() {
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        String token = prefs.getString(KEY_PAIRING_TOKEN, "");
        String hybridMode = prefs.getString(KEY_HYBRID_MODE, HybridModePolicy.MODE_AUTO);
        JoinToken joined = parseEncryptedTargets(token);
        // If legacy ws:// was purged, clear it cleanly from SharedPreferences too.
        if (!token.isEmpty() && joined.peers.isEmpty()) {
            prefs.edit().remove(KEY_PAIRING_TOKEN).apply();
        }
        P2PNodeEngine eng = this.engine;
        if (eng == null) return;
        eng.setLocalMode(false); // Strictly encrypted wss:// only in production Android app.
        eng.setBootstrapTargets(joined.peers);
        eng.updateHybridState(HybridModePolicy.PROFILE_MOBILE, hybridMode, detectCharging(), detectNetworkType());
        eng.triggerReconnectNow();
        refreshStatus();
    }

    private static JoinToken parseEncryptedTargets(String rawToken) {
        StringBuilder combined = new StringBuilder();
        if (rawToken != null && !rawToken.trim().isEmpty()) {
            String t = rawToken.trim();
            String low = t.toLowerCase();
            // Purge any legacy plaintext ws:// token (even if wrapped inside chain://).
            if (!low.startsWith("ws://")) {
                try {
                    JoinToken probe = JoinToken.parse(t);
                    boolean hasPlainWs = false;
                    for (String p : probe.peers) {
                        if (p != null && p.toLowerCase().startsWith("ws://")) {
                            hasPlainWs = true;
                            break;
                        }
                    }
                    if (!hasPlainWs) combined.append(t);
                } catch (Exception ignored) {
                }
            }
        }
        if (combined.length() == 0 && DEFAULT_ENCRYPTED_SEEDS.length > 0) {
            for (int i = 0; i < DEFAULT_ENCRYPTED_SEEDS.length; i++) {
                if (i > 0) combined.append(',');
                combined.append(DEFAULT_ENCRYPTED_SEEDS[i]);
            }
        }
        try {
            return JoinToken.parse(combined.toString());
        } catch (Exception ignored) {
            return JoinToken.parse("");
        }
    }

    private void startAll() {
        stopping.set(false);
        isRunning = true;
        dnsIpInt = TunPacketCodec.parseIpv4Int(TUN_DNS_IP);
        persistPool = Executors.newSingleThreadExecutor();

        createNotificationChannel();
        startForegroundCompat(buildNotification("Iniciando nodo cifrado Mi-Chain..."));

        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        String token = prefs.getString(KEY_PAIRING_TOKEN, "");
        String hybridMode = prefs.getString(KEY_HYBRID_MODE, HybridModePolicy.MODE_AUTO);

        File dataDir = getFilesDir();
        Wallet wallet = Wallet.loadOrCreate(new File(dataDir, "wallet.json"));
        activeWallet = wallet;

        JoinToken joined = parseEncryptedTargets(token);

        ChainCore chain = new ChainCore(
                joined.networkId != null ? joined.networkId : ChainCore.DEFAULT_NETWORK_ID,
                ChainCore.DEFAULT_DIFFICULTY,
                ChainCore.DEFAULT_BLOCK_INTERVAL_MS
        );
        chain.loadFromDirectory(dataDir);

        // Strictly encrypted P2P (localMode=false blocks plaintext ws:// and private IP leaks).
        engine = new P2PNodeEngine(wallet, chain, this::protectSocket, false);
        activeEngine = engine;
        engine.setBootstrapTargets(joined.peers);
        engine.setStatusListener(this::refreshStatus);
        engine.setPersistListener(() -> {
            ExecutorService pp = persistPool;
            if (pp != null && !pp.isShutdown()) {
                pp.execute(() -> chain.saveToDirectory(dataDir));
            }
        });
        engine.updateHybridState(HybridModePolicy.PROFILE_MOBILE, hybridMode, detectCharging(), detectNetworkType());

        gateway = new LocalGatewayServer(engine, 4001);
        try {
            activeGatewayPort = gateway.start();
        } catch (IOException e) {
            activeGatewayPort = 0;
        }

        registerEnvironmentMonitors();
        setupVpnTunnel();
        engine.start();
        startAutoDiscovery();
        refreshStatus();
    }

    private void startAutoDiscovery() {
        P2PNodeEngine eng = this.engine;
        if (eng == null) return;
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
            if (wm != null) {
                multicastLock = wm.createMulticastLock("mi-chain-lan-discovery");
                multicastLock.setReferenceCounted(false);
                multicastLock.acquire();
            }
        } catch (Exception ignored) {
        }
        lanDiscovery = new LanDiscoveryClient(
                eng.chain,
                eng.wallet.nodeId,
                (wssUrl, certPin, nodeId, height, relayCapable) ->
                        eng.registerDiscoveredSeed(wssUrl, certPin, "LAN"),
                statusMsg -> {
                    if (eng.getHandshakedPeerCount() == 0) {
                        eng.setLastEvent(statusMsg);
                    }
                }
        );
        lanDiscovery.start();

        // Fetch rotating signed wss:// seed list for 4G/5G connectivity outside Wi-Fi.
        new Thread(() -> {
            for (SeedListFetcher.SeedEntry s : SeedListFetcher.fetch(SeedListFetcher.DEFAULT_SEEDS_URL, eng.chain.networkId)) {
                eng.registerDiscoveredSeed(s.wssUrl, s.certSha256, "SEEDS");
            }
        }, "mi-chain-seeds").start();
    }

    private void setupVpnTunnel() {
        try {
            Builder builder = new Builder()
                    .setSession("Mi-Chain .chain")
                    .setMtu(1500)
                    .addAddress(TUN_CLIENT_IP, 24)
                    .addDnsServer(TUN_DNS_IP)
                    .addRoute(TUN_DNS_IP, 32)
                    .addRoute(VIRTUAL_GATEWAY_IP, 32);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // Prevents Android from treating downloads (GitHub, browser) as metered/throttled.
                builder.setMetered(false);
            }

            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (Exception ignored) {
            }

            tunInterface = builder.establish();
            if (tunInterface == null) {
                stopAll();
                return;
            }
            Network baseNet = underlyingNetwork;
            if (baseNet != null) {
                try {
                    setUnderlyingNetworks(new Network[]{baseNet});
                } catch (Exception ignored) {
                }
            }
            tunOut = new FileOutputStream(tunInterface.getFileDescriptor());
            dnsPool = Executors.newFixedThreadPool(32);
            tcpBridge = new TunTcpBridge(VIRTUAL_GATEWAY_IP, activeGatewayPort, this::writeTunPacket);

            tunReaderThread = new Thread(this::tunReadLoop, "mi-chain-tun-reader");
            tunReaderThread.setDaemon(true);
            tunReaderThread.start();
        } catch (Exception e) {
            stopAll();
        }
    }

    private void tunReadLoop() {
        FileInputStream in = new FileInputStream(tunInterface.getFileDescriptor());
        byte[] buf = new byte[4096];
        try {
            while (!stopping.get() && tunInterface != null) {
                int len = in.read(buf);
                if (len <= 0) {
                    if (len < 0) break;
                    continue;
                }
                TunPacketCodec.Ipv4Packet ip = TunPacketCodec.parseIpv4(buf, len);
                if (ip == null) continue;

                if (ip.protocol == TunPacketCodec.PROTO_UDP && ip.dstIp == dnsIpInt) {
                    TunPacketCodec.UdpDatagram udp = TunPacketCodec.parseUdp(ip);
                    if (udp != null && udp.dstPort == 53) {
                        dnsPool.execute(() -> handleDnsPacket(ip, udp));
                    }
                } else if (ip.protocol == TunPacketCodec.PROTO_TCP && tcpBridge != null
                        && tcpBridge.handlesDestination(ip.dstIp)) {
                    TunPacketCodec.TcpSegment tcp = TunPacketCodec.parseTcp(ip);
                    if (tcp != null) {
                        tcpBridge.handlePacket(ip, tcp);
                    }
                }
            }
        } catch (IOException ignored) {
        }
    }

    private void handleDnsPacket(TunPacketCodec.Ipv4Packet ip, TunPacketCodec.UdpDatagram udp) {
        byte[] resp;
        DnsCodec.Query q = DnsCodec.parseQuery(udp.payload);
        if (q == null) {
            if (udp.payload.length >= 12) {
                int id = ((udp.payload[0] & 0xFF) << 8) | (udp.payload[1] & 0xFF);
                int fl = ((udp.payload[2] & 0xFF) << 8) | (udp.payload[3] & 0xFF);
                resp = DnsCodec.buildErrorResponse(id, fl, null, DnsCodec.RCODE_FORMERR);
            } else {
                return;
            }
        } else if (isChainDomain(q.qname)) {
            resp = resolveChainDns(q);
        } else {
            resp = forwardUpstreamDns(udp.payload, q);
        }
        if (resp != null) {
            byte[] replyPkt = TunPacketCodec.buildUdpIpv4Packet(
                    ip.dstIp, ip.srcIp, udp.dstPort, udp.srcPort, resp);
            writeTunPacket(replyPkt);
        }
    }

    private byte[] resolveChainDns(DnsCodec.Query q) {
        String name = q.qname.endsWith(".") ? q.qname.substring(0, q.qname.length() - 1) : q.qname;
        if ("chain".equals(name)) {
            return DnsCodec.buildErrorResponse(q.id, q.flags, q.questionBytes, DnsCodec.RCODE_NXDOMAIN);
        }
        P2PNodeEngine eng = this.engine;
        Map<String, Object> rec = eng != null ? eng.resolveNameRecord(name) : null;
        if (rec == null) {
            return DnsCodec.buildErrorResponse(q.id, q.flags, q.questionBytes, DnsCodec.RCODE_NXDOMAIN);
        }
        if (q.qtype == DnsCodec.TYPE_A || q.qtype == DnsCodec.TYPE_ANY) {
            return DnsCodec.buildAResponse(q, VIRTUAL_GATEWAY_IP, 15);
        }
        if (q.qtype == DnsCodec.TYPE_TXT) {
            String txt = "contentHash=" + rec.get("contentHash")
                    + " block=" + rec.get("blockIndex")
                    + " public=" + Boolean.TRUE.equals(rec.get("isPublic"));
            return DnsCodec.buildTxtResponse(q, txt, 15);
        }
        return DnsCodec.buildNoDataResponse(q);
    }

    private byte[] forwardUpstreamDns(byte[] queryPayload, DnsCodec.Query q) {
        String cacheKey = q.qname + ":" + q.qtype + ":" + q.qclass;
        byte[] cached = getCachedDns(cacheKey, q.id);
        if (cached != null) return cached;

        List<String> servers = new ArrayList<>(upstreamDnsServers);
        if (!servers.contains(UPSTREAM_DNS_PRIMARY)) servers.add(UPSTREAM_DNS_PRIMARY);
        if (!servers.contains(UPSTREAM_DNS_FALLBACK)) servers.add(UPSTREAM_DNS_FALLBACK);

        for (String srv : servers) {
            try (DatagramSocket sock = new DatagramSocket()) {
                protect(sock);
                sock.setSoTimeout(UPSTREAM_DNS_TIMEOUT_MS);
                InetAddress addr = InetAddress.getByName(srv);
                sock.send(new DatagramPacket(queryPayload, queryPayload.length, addr, 53));
                byte[] rx = new byte[4096];
                DatagramPacket pkt = new DatagramPacket(rx, rx.length);
                sock.receive(pkt);
                int len = pkt.getLength();
                if (len < 12) continue;
                byte[] out = new byte[len];
                System.arraycopy(rx, 0, out, 0, len);
                putCachedDns(cacheKey, out);
                return out;
            } catch (IOException ignored) {
            }
        }
        return DnsCodec.buildErrorResponse(q.id, q.flags, q.questionBytes, DnsCodec.RCODE_SERVFAIL);
    }

    private byte[] getCachedDns(String key, int queryId) {
        long now = System.currentTimeMillis();
        synchronized (dnsCache) {
            DnsCacheEntry entry = dnsCache.get(key);
            if (entry == null) return null;
            if (entry.expiresAtMs <= now) {
                dnsCache.remove(key);
                return null;
            }
            byte[] copy = new byte[entry.wire.length];
            System.arraycopy(entry.wire, 0, copy, 0, copy.length);
            copy[0] = (byte) ((queryId >>> 8) & 0xFF);
            copy[1] = (byte) (queryId & 0xFF);
            return copy;
        }
    }

    private void putCachedDns(String key, byte[] wire) {
        if (wire == null || wire.length < 12) return;
        boolean isResponse = (wire[2] & 0x80) != 0;
        boolean isTruncated = (wire[2] & 0x02) != 0;
        int rcode = wire[3] & 0x0F;
        if (!isResponse || isTruncated || (rcode != 0 && rcode != 3)) return;
        long ttlMs = rcode == 0 ? DNS_CACHE_TTL_OK_MS : DNS_CACHE_TTL_NX_MS;
        byte[] copy = new byte[wire.length];
        System.arraycopy(wire, 0, copy, 0, wire.length);
        synchronized (dnsCache) {
            while (dnsCache.size() >= DNS_CACHE_MAX_ENTRIES) {
                String eldest = dnsCache.keySet().iterator().next();
                dnsCache.remove(eldest);
            }
            dnsCache.put(key, new DnsCacheEntry(copy, System.currentTimeMillis() + ttlMs));
        }
    }

    private void writeTunPacket(byte[] packet) {
        FileOutputStream out = tunOut;
        if (out == null || stopping.get()) return;
        synchronized (tunWriteLock) {
            try {
                out.write(packet);
                out.flush();
            } catch (IOException ignored) {
            }
        }
    }

    private boolean protectSocket(Socket s) {
        try {
            return protect(s);
        } catch (Exception ignored) {
            return false;
        }
    }

    private void registerEnvironmentMonitors() {
        batteryReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                P2PNodeEngine eng = engine;
                if (eng != null) {
                    eng.updateHybridState(null, null, parseCharging(intent), null);
                }
            }
        };
        registerReceiver(batteryReceiver, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));

        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm != null) {
            // Seed current non-VPN network DNS immediately before callback fires.
            pickInitialUnderlyingNetwork(cm);
            networkCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    applyUnderlyingNetwork(cm, network);
                }

                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    applyUnderlyingNetwork(cm, network);
                }

                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                    refreshUpstreamDns(lp);
                }

                @Override
                public void onLost(Network network) {
                    if (network.equals(underlyingNetwork)) {
                        underlyingNetwork = null;
                        pickInitialUnderlyingNetwork(cm);
                    }
                    updateNet(cm);
                }
            };
            try {
                NetworkRequest req = new NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build();
                cm.registerNetworkCallback(req, networkCallback);
            } catch (Exception ignored) {
            }
        }
    }

    private void pickInitialUnderlyingNetwork(ConnectivityManager cm) {
        try {
            Network[] all = cm.getAllNetworks();
            for (Network n : all) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps != null
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    applyUnderlyingNetwork(cm, n);
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                        return;
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void applyUnderlyingNetwork(ConnectivityManager cm, Network network) {
        if (network == null) return;
        underlyingNetwork = network;
        try {
            refreshUpstreamDns(cm.getLinkProperties(network));
        } catch (Exception ignored) {
        }
        if (tunInterface != null) {
            try {
                setUnderlyingNetworks(new Network[]{network});
            } catch (Exception ignored) {
            }
        }
        updateNet(cm);
    }

    private void refreshUpstreamDns(LinkProperties lp) {
        if (lp == null) return;
        List<String> found = new ArrayList<>();
        for (InetAddress addr : lp.getDnsServers()) {
            if (!(addr instanceof Inet4Address)) continue;
            String host = addr.getHostAddress();
            if (host == null || host.isEmpty() || TUN_DNS_IP.equals(host) || host.startsWith("127.")) continue;
            if (!found.contains(host)) found.add(host);
        }
        if (!found.isEmpty()) {
            upstreamDnsServers.clear();
            upstreamDnsServers.addAll(found);
        }
    }

    private void updateNet(ConnectivityManager cm) {
        P2PNodeEngine eng = engine;
        if (eng != null) {
            eng.updateHybridState(null, null, null, detectNetworkType(cm));
        }
    }

    private int detectBatteryPct() {
        Intent sticky = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        if (sticky == null) return -1;
        int level = sticky.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = sticky.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
        if (level < 0 || scale <= 0) return -1;
        return Math.round((level * 100f) / scale);
    }

    private boolean detectCharging() {
        Intent sticky = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        return parseCharging(sticky);
    }

    private static boolean parseCharging(Intent intent) {
        if (intent == null) return false;
        int status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
        int plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
        return plugged != 0
                || status == BatteryManager.BATTERY_STATUS_CHARGING
                || status == BatteryManager.BATTERY_STATUS_FULL;
    }

    private String detectNetworkType() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        return detectNetworkType(cm);
    }

    private String detectNetworkType(ConnectivityManager cm) {
        if (cm == null) return "unknown";
        Network active = underlyingNetwork != null ? underlyingNetwork : cm.getActiveNetwork();
        if (active == null) return "offline";
        NetworkCapabilities caps = cm.getNetworkCapabilities(active);
        if (caps == null) return "offline";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "ethernet";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
        return "unknown";
    }

    private void refreshStatus() {
        P2PNodeEngine eng = engine;
        if (eng == null) return;
        // Release Wi-Fi MulticastLock once connected so radio doesn't throttle normal downloads.
        try {
            WifiManager.MulticastLock ml = multicastLock;
            if (ml != null) {
                boolean needLock = eng.getHandshakedPeerCount() == 0 && "wifi".equals(detectNetworkType());
                if (needLock && !ml.isHeld()) ml.acquire();
                else if (!needLock && ml.isHeld()) ml.release();
            }
        } catch (Exception ignored) {
        }
        Map<String, Object> snap = eng.getStatusSnapshot();
        snap.put("batteryPct", detectBatteryPct());
        activeSnapshot = snap;
        long now = System.currentTimeMillis();
        if (now - lastNotifUpdateMs >= 2_000L) {
            lastNotifUpdateMs = now;
            String modeLabel = eng.getModeStatus().miningAllowed ? "Completo + Minero" : "Ligero (.chain DNS)";
            String text = modeLabel + " | #" + snap.get("chainHeight")
                    + " | Peers: " + snap.get("peerCount")
                    + " | Sig: " + snap.get("nextBlockCountdown");
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
        }
    }

    private void stopAll() {
        if (!stopping.compareAndSet(false, true)) return;
        isRunning = false;
        activeSnapshot = null;

        try {
            if (batteryReceiver != null) unregisterReceiver(batteryReceiver);
        } catch (Exception ignored) {
        }
        batteryReceiver = null;

        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm != null && networkCallback != null) cm.unregisterNetworkCallback(networkCallback);
        } catch (Exception ignored) {
        }
        networkCallback = null;

        if (lanDiscovery != null) {
            lanDiscovery.stop();
            lanDiscovery = null;
        }
        try {
            if (multicastLock != null && multicastLock.isHeld()) multicastLock.release();
        } catch (Exception ignored) {
        }
        multicastLock = null;
        if (tcpBridge != null) {
            tcpBridge.closeAll();
            tcpBridge = null;
        }
        if (dnsPool != null) {
            dnsPool.shutdownNow();
            dnsPool = null;
        }
        if (engine != null) {
            engine.chain.saveToDirectory(getFilesDir());
            engine.stop();
            engine = null;
        }
        activeEngine = null;
        if (persistPool != null) {
            persistPool.shutdownNow();
            persistPool = null;
        }
        if (gateway != null) {
            gateway.stop();
            gateway = null;
        }
        try {
            if (tunInterface != null) tunInterface.close();
        } catch (IOException ignored) {
        }
        tunInterface = null;
        tunOut = null;
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    private static boolean isChainDomain(String qname) {
        if (qname == null) return false;
        String n = qname.endsWith(".") ? qname.substring(0, qname.length() - 1) : qname;
        return "chain".equals(n) || n.endsWith(".chain");
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Mi-Chain VPN & Nodo", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Mantiene activo el resolver DNS .chain y el nodo hibrido P2P");
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private void startForegroundCompat(Notification notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, notification);
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, openIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Intent stopIntent = new Intent(this, MiChainVpnService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stopIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Mi-Chain Nodo Activo")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        null, "Detener", stopPi).build())
                .build();
    }
}
