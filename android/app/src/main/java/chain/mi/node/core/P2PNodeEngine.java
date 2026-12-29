package chain.mi.node.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure-Java hybrid P2P node speaking exact p2p-chain/1 protocol with Node.js peers.
 * v1.0.1 adds:
 * - Explicit bootstrap validation diagnostics (never silently drops blocked ws:// or private IPs)
 * - ERROR handling before handshake completion (surfaces GENESIS/DIFFICULTY/INTERVAL mismatches)
 * - Automatic GET_PUBLIC_NAMES discovery with per-entry Merkle proof verification in Light mode
 * - Live mining state/sequence telemetry and persistence callback hook
 */
public final class P2PNodeEngine {
    public static final class PeerConn {
        public final String endpoint;
        public final WsClient client;
        public volatile String nodeId;
        public volatile String publicKey;
        public volatile boolean handshaked;
        public volatile String remoteMode = "full";
        public volatile long remoteHeight = 0L;
        public volatile double rttMs = 9999.0;
        public volatile long lastPingSentNs = 0L;
        public volatile String lastPingToken = null;
        private List<Map<String, Object>> pendingHeaders = null;

        PeerConn(String endpoint, WsClient client) {
            this.endpoint = endpoint;
            this.client = client;
        }
    }

    public static final String SITE_BUNDLE_TYPE = "mi-chain-site/1";
    public static final String SITE_BUNDLE_FILENAME = "mi-chain-site.bundle.json";
    public static final int MAX_SITE_BUNDLE_FILES = 200;
    public static final int MAX_SITE_BUNDLE_RAW_BYTES = 5 * 1024 * 1024;

    public static final class ResolvedContent {
        public final String name;
        public final String contentHash;
        public final long blockIndex;
        public final boolean isPublic;
        public final String contentType;
        public final String fileName;
        public final byte[] data;
        public final boolean fallbackPrevious;
        public final boolean isSiteBundle;

        ResolvedContent(String name, String contentHash, long blockIndex, boolean isPublic,
                        String contentType, String fileName, byte[] data, boolean fallbackPrevious,
                        boolean isSiteBundle) {
            this.name = name;
            this.contentHash = contentHash;
            this.blockIndex = blockIndex;
            this.isPublic = isPublic;
            this.contentType = contentType;
            this.fileName = fileName;
            this.data = data;
            this.fallbackPrevious = fallbackPrevious;
            this.isSiteBundle = isSiteBundle;
        }
    }

    public interface StatusListener {
        void onStatusChanged();
    }

    public interface PersistListener {
        void onPersistNeeded();
    }

    public final Wallet wallet;
    public final ChainCore chain;
    public final WsClient.SocketProtector socketProtector;
    public volatile boolean localMode;

    private final List<String> bootstrapEndpoints = new CopyOnWriteArrayList<>();
    private final List<String> rejectedTargets = new CopyOnWriteArrayList<>();
    private final Map<String, String> certPins = new ConcurrentHashMap<>();
    private final Map<String, PeerConn> peers = new ConcurrentHashMap<>();
    private final Map<String, String> knownNodeKeys = new ConcurrentHashMap<>();
    private final Set<String> seenMsgIds = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final Map<String, CompletableFuture<Map<String, Object>>> pendingName = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<Map<String, Object>>> pendingManifest = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<byte[]>> pendingChunk = new ConcurrentHashMap<>();
    private final Map<String, String> pendingChunkExpectedHash = new ConcurrentHashMap<>();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile AtomicBoolean currentMinerStop = new AtomicBoolean(true);
    private volatile String configuredMode = HybridModePolicy.MODE_AUTO;
    private volatile String profile = HybridModePolicy.PROFILE_MOBILE;
    private volatile boolean charging = false;
    private volatile String networkType = "unknown";
    private volatile HybridModePolicy.Status modeStatus;
    private volatile Thread supervisorThread;
    private volatile Thread minerThread;
    private volatile StatusListener statusListener;
    private volatile PersistListener persistListener;
    private volatile long blocksMinedCount = 0L;
    private volatile String miningState = "paused_light";
    private volatile String lastEvent = "Sin bootstrap configurado";
    private volatile long lastDialAttemptMs = 0L;
    private volatile int lanDiscoveredCount = 0;

    public P2PNodeEngine(Wallet wallet, ChainCore chain, WsClient.SocketProtector socketProtector, boolean localMode) {
        this.wallet = wallet;
        this.chain = chain;
        this.socketProtector = socketProtector;
        this.localMode = localMode;
        this.modeStatus = HybridModePolicy.evaluate(profile, configuredMode, charging, networkType);
        updateMiningStateLabel();
    }

    public void setStatusListener(StatusListener listener) {
        this.statusListener = listener;
    }

    public void setPersistListener(PersistListener listener) {
        this.persistListener = listener;
    }

    public void setLocalMode(boolean localMode) {
        this.localMode = localMode;
    }

    public void setLastEvent(String event) {
        if (event != null && !event.isEmpty()) {
            this.lastEvent = event;
            notifyListener();
        }
    }

    public void setBootstrapTargets(List<String> endpoints) {
        bootstrapEndpoints.clear();
        rejectedTargets.clear();
        if (endpoints != null) {
            for (String ep : endpoints) {
                if (ep == null || ep.trim().isEmpty()) continue;
                String clean = ep.trim();
                String problem = validateEndpointReason(clean);
                if (problem == null) {
                    if (!bootstrapEndpoints.contains(clean)) {
                        bootstrapEndpoints.add(clean);
                    }
                } else {
                    rejectedTargets.add(clean + " -> " + problem);
                }
            }
        }
        if (bootstrapEndpoints.isEmpty()) {
            lastEvent = "Escuchando Wi-Fi para descubrir tu PC cifrado...";
        } else {
            lastEvent = "Conectando por canal cifrado P2P (" + bootstrapEndpoints.size() + " semilla(s))";
        }
        notifyListener();
    }

    public void triggerReconnectNow() {
        lastDialAttemptMs = 0L;
        if (!running.get()) return;
        for (PeerConn p : peers.values()) {
            if (!p.client.isOpen()) peers.remove(p.endpoint);
        }
        new Thread(() -> {
            for (String ep : bootstrapEndpoints) {
                PeerConn ex = peers.get(ep);
                if (ex == null || !ex.client.isOpen()) {
                    dial(ep);
                } else if (ex.handshaked) {
                    requestSync(ex);
                }
            }
        }, "mi-chain-reconnect").start();
    }

    public synchronized HybridModePolicy.Status updateHybridState(String newProfile, String newConfiguredMode,
                                                                    Boolean newCharging, String newNetworkType) {
        if (newProfile != null) this.profile = newProfile;
        if (newConfiguredMode != null) this.configuredMode = newConfiguredMode;
        if (newCharging != null) this.charging = newCharging;
        if (newNetworkType != null) this.networkType = newNetworkType;

        HybridModePolicy.Status next = HybridModePolicy.evaluate(profile, configuredMode, charging, networkType);
        String prevEffective = this.modeStatus.effectiveMode;
        this.modeStatus = next;

        if (!next.miningAllowed) {
            currentMinerStop.set(true);
            miningState = "paused_light";
        } else if (running.get()) {
            ensureMinerRunning();
        }
        updateMiningStateLabel();
        if (!prevEffective.equals(next.effectiveMode)) {
            lastEvent = "Modo -> " + next.effectiveMode + " (" + next.reason + ")";
            if (running.get()) {
                new Thread(() -> {
                    // Announce updated full/light mode to peers so cooperative rewards include active miners!
                    for (PeerConn p : peers.values()) {
                        if (p.handshaked && p.client.isOpen()) {
                            send(p, "HELLO", buildHandshakePayload());
                        }
                    }
                    syncAllPeers();
                }, "mi-chain-mode-sync").start();
            }
        }
        notifyListener();
        return next;
    }

    public HybridModePolicy.Status getModeStatus() {
        return modeStatus;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) return;
        if (bootstrapEndpoints.isEmpty()) {
            lastEvent = "Escuchando Wi-Fi (UDP 41234) para encontrar tu PC...";
        } else {
            lastEvent = "Conectando a " + bootstrapEndpoints.size() + " nodo(s) cifrado(s)";
        }
        supervisorThread = new Thread(this::supervisorLoop, "mi-chain-supervisor");
        supervisorThread.setDaemon(true);
        supervisorThread.start();
        if (modeStatus.miningAllowed) {
            ensureMinerRunning();
        }
        notifyListener();
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) return;
        currentMinerStop.set(true);
        miningState = "stopped";
        lastEvent = "Detenido";
        for (PeerConn p : peers.values()) {
            p.client.close("Node stopping");
        }
        peers.clear();
        if (supervisorThread != null) supervisorThread.interrupt();
        if (minerThread != null) minerThread.interrupt();
        notifyPersist();
        notifyListener();
    }

    private synchronized void ensureMinerRunning() {
        if (!running.get() || !modeStatus.miningAllowed) return;
        Thread existing = minerThread;
        if (existing != null && existing.isAlive() && !currentMinerStop.get()) return;
        // Signal any previous sleeping miner to exit, then start a fresh one with its own stop flag.
        currentMinerStop.set(true);
        final AtomicBoolean myStop = new AtomicBoolean(false);
        currentMinerStop = myStop;
        minerThread = new Thread(() -> minerLoop(myStop), "mi-chain-miner");
        minerThread.setDaemon(true);
        minerThread.setPriority(Thread.MIN_PRIORITY);
        minerThread.start();
    }

    private void updateMiningStateLabel() {
        if (!running.get()) {
            miningState = "stopped";
            return;
        }
        if (!modeStatus.miningAllowed) {
            miningState = "paused_light";
            return;
        }
        if (chain.currentlyHashing) {
            miningState = "hashing";
            return;
        }
        if (chain.getMsUntilNextBlock(System.currentTimeMillis()) > 0L) {
            miningState = "waiting_interval";
            return;
        }
        miningState = "ready";
    }

    private void minerLoop(AtomicBoolean myStop) {
        long startWaitSyncMs = System.currentTimeMillis();
        while (running.get() && modeStatus.miningAllowed && !myStop.get()) {
            try {
                // Give a freshly connected peer up to 2s to deliver CHAIN before mining locally.
                if (hasPeerAhead() && (System.currentTimeMillis() - startWaitSyncMs < 2_500L)) {
                    miningState = "waiting_sync";
                    notifyListener();
                    Thread.sleep(400L);
                    continue;
                }
                long waitMs = chain.getMsUntilNextBlock(System.currentTimeMillis());
                if (waitMs > 0L) {
                    miningState = "waiting_interval";
                    notifyListener();
                    Thread.sleep(Math.min(waitMs, 1_000L));
                    continue;
                }
                miningState = "hashing";
                notifyListener();
                Map<String, Object> mined = chain.mineNextBlock(wallet.address, getActiveMinerAddresses(), myStop);
                if (mined != null) {
                    blocksMinedCount++;
                    long idx = JsonCodec.getLong(mined, "index", 0L);
                    lastEvent = "Bloque #" + idx + " minado (+2 tokens)";
                    broadcast("NEW_BLOCK", buildNewBlockPayload(mined));
                    notifyPersist();
                    updateMiningStateLabel();
                    notifyListener();
                } else {
                    updateMiningStateLabel();
                    Thread.sleep(400L);
                }
            } catch (InterruptedException ignored) {
                break;
            } catch (Exception e) {
                lastEvent = "Error minado: " + e.getMessage();
                try {
                    Thread.sleep(3_000L);
                } catch (InterruptedException ignored) {
                    break;
                }
            }
        }
        updateMiningStateLabel();
    }

    private boolean hasPeerAhead() {
        long local = chain.getChainHeight();
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen() && p.remoteHeight > local) {
                return true;
            }
        }
        return false;
    }

    private void supervisorLoop() {
        long backoffMs = 2_000L;
        int pingTick = 0;
        while (running.get()) {
            try {
                boolean connectedAny = false;
                if (!bootstrapEndpoints.isEmpty()) {
                    lastDialAttemptMs = System.currentTimeMillis();
                }
                for (String ep : bootstrapEndpoints) {
                    PeerConn existing = peers.get(ep);
                    if (existing == null || !existing.client.isOpen()) {
                        dial(ep);
                    } else {
                        connectedAny = true;
                    }
                }
                if (++pingTick % 3 == 0) {
                    for (PeerConn p : peers.values()) {
                        if (p.handshaked && p.client.isOpen()) {
                            String tok = CryptoUtil.randomHex(8);
                            p.lastPingToken = tok;
                            p.lastPingSentNs = System.nanoTime();
                            p.client.sendPing(tok.getBytes(StandardCharsets.US_ASCII));
                        }
                    }
                }
                if (pingTick % 6 == 0) {
                    for (PeerConn p : getSortedFullPeers()) {
                        requestPublicNames(p);
                    }
                }
                updateMiningStateLabel();
                notifyListener();
                backoffMs = connectedAny ? 2_000L : Math.min(backoffMs * 2L, 20_000L);
                Thread.sleep(connectedAny ? 5_000L : backoffMs);
            } catch (InterruptedException ignored) {
                break;
            } catch (Exception ignored) {
            }
        }
    }

    public void registerDiscoveredSeed(String wssUrl, String certSha256, String sourceLabel) {
        if (wssUrl == null || !wssUrl.toLowerCase().startsWith("wss://")) return;
        String clean = wssUrl.trim();
        String pin = (certSha256 != null && CryptoUtil.isHash64(certSha256.toLowerCase()))
                ? certSha256.toLowerCase()
                : null;
        if (pin != null) {
            certPins.put(clean, pin);
        } else if (isPrivateHostSafe(clean)) {
            return; // Never trust unpinned private wss:// endpoints.
        }
        boolean added = false;
        if (!bootstrapEndpoints.contains(clean)) {
            bootstrapEndpoints.add(clean);
            added = true;
            if ("LAN".equals(sourceLabel)) lanDiscoveredCount++;
        }
        if (added) {
            lastEvent = "Nodo cifrado descubierto (" + sourceLabel + "): rotacion VPS activa";
            notifyListener();
            if (running.get()) {
                new Thread(() -> {
                    PeerConn ex = peers.get(clean);
                    if (ex == null || !ex.client.isOpen()) dial(clean);
                }, "mi-chain-seed-dial").start();
            }
        }
    }

    private static boolean isPrivateHostSafe(String url) {
        try {
            String host = java.net.URI.create(url).getHost();
            return host == null || isPrivateHost(host);
        } catch (Exception ignored) {
            return true;
        }
    }

    public List<String> getActiveMinerAddresses() {
        List<String> out = new ArrayList<>();
        out.add(wallet.address);
        for (PeerConn p : peers.values()) {
            if (!p.handshaked || !p.client.isOpen()) continue;
            if ("light".equals(p.remoteMode)) continue;
            if (p.publicKey == null || p.publicKey.isEmpty()) continue;
            try {
                String addr = CryptoUtil.deriveAddress(p.publicKey);
                if (ChainCore.isValidAddress(addr) && !out.contains(addr)) {
                    out.add(addr);
                }
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    public Map<String, Object> getRotatingVpsStatus() {
        List<String> eligible = new ArrayList<>();
        if (modeStatus.relayAllowed) {
            eligible.add(wallet.nodeId);
        }
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen() && !"light".equals(p.remoteMode) && !eligible.contains(p.nodeId)) {
                eligible.add(p.nodeId);
            }
        }
        long epoch = chain.getHeaderHeight();
        eligible.sort(Comparator.comparing(nid -> CryptoUtil.hashData(epoch + ":" + nid)));
        int rank = -1;
        for (int i = 0; i < eligible.size(); i++) {
            if (wallet.nodeId.equals(eligible.get(i))) {
                rank = i + 1;
                break;
            }
        }
        Map<String, Object> out = JsonCodec.obj();
        out.put("rotationRule", "all-full-nodes-become-vps");
        out.put("poolSize", (long) eligible.size());
        out.put("primaryVps", eligible.isEmpty() ? "" : eligible.get(0));
        out.put("selfRank", (long) rank);
        out.put("selfRole", rank == 1 ? "PRIMARY_VPS" : (rank > 1 ? "ROTATING_VPS" : "CLIENT_LIGHT"));
        return out;
    }

    private void dial(String endpoint) {
        if (!running.get() || validateEndpointReason(endpoint) != null) return;
        final PeerConn[] holder = new PeerConn[1];
        String pin = certPins.get(endpoint);
        WsClient ws = new WsClient(endpoint, socketProtector, pin, new WsClient.Listener() {
            @Override
            public void onText(String text) {
                PeerConn p = holder[0];
                if (p != null) handleMessage(p, text);
            }

            @Override
            public void onPong(byte[] payload) {
                PeerConn p = holder[0];
                if (p == null || p.lastPingToken == null) return;
                String got = new String(payload, StandardCharsets.US_ASCII);
                if (got.equals(p.lastPingToken)) {
                    double sample = (System.nanoTime() - p.lastPingSentNs) / 1e6;
                    p.rttMs = p.rttMs >= 9000.0 ? sample : (p.rttMs * 0.6 + sample * 0.4);
                    p.lastPingToken = null;
                }
            }

            @Override
            public void onClose(String reason) {
                peers.remove(endpoint);
                if (reason != null && !reason.equals("Node stopping")) {
                    lastEvent = "Desconectado de " + endpoint + " (" + reason + ")";
                }
                notifyListener();
            }
        });
        PeerConn conn = new PeerConn(endpoint, ws);
        holder[0] = conn;
        peers.put(endpoint, conn);
        try {
            ws.connect(6_000);
            send(conn, "HELLO", buildHandshakePayload());
            lastEvent = "Handshake enviado a " + endpoint;
            notifyListener();
        } catch (Exception e) {
            peers.remove(endpoint);
            String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            lastEvent = "Fallo conexion a " + endpoint + ": " + msg;
            notifyListener();
        }
    }

    private Map<String, Object> buildHandshakePayload() {
        String challenge = CryptoUtil.randomHex(32);
        Map<String, Object> signingObj = JsonCodec.obj();
        signingObj.put("protocol", ChainCore.PROTOCOL_VERSION);
        signingObj.put("nodeId", wallet.nodeId);
        signingObj.put("networkId", chain.networkId);
        signingObj.put("genesisHash", chain.genesisHash);
        signingObj.put("difficulty", (long) chain.difficulty);
        signingObj.put("minBlockIntervalMs", chain.minBlockIntervalMs);
        signingObj.put("challenge", challenge);
        String signature = wallet.sign(signingObj);

        Map<String, Object> payload = JsonCodec.obj();
        payload.put("protocol", ChainCore.PROTOCOL_VERSION);
        payload.put("nodeId", wallet.nodeId);
        payload.put("publicKey", wallet.publicKey);
        payload.put("mode", modeStatus.effectiveMode);
        payload.put("profile", modeStatus.profile);
        payload.put("relayCapable", false);
        payload.put("natBehind", true);
        payload.put("challenge", challenge);
        payload.put("signature", signature);
        payload.put("networkId", chain.networkId);
        payload.put("chainHeight", (long) chain.getHeaderHeight());
        payload.put("genesisHash", chain.genesisHash);
        payload.put("difficulty", (long) chain.difficulty);
        payload.put("minBlockIntervalMs", chain.minBlockIntervalMs);
        payload.put("region", "android");
        return payload;
    }

    private String verifyRemoteHandshakeReason(Map<String, Object> payload) {
        if (!ChainCore.PROTOCOL_VERSION.equals(JsonCodec.getString(payload, "protocol", ""))) {
            return "PROTOCOL_MISMATCH";
        }
        if (!chain.networkId.equals(JsonCodec.getString(payload, "networkId", ""))) {
            return "NETWORK_MISMATCH";
        }
        if (!chain.genesisHash.equals(JsonCodec.getString(payload, "genesisHash", ""))) {
            return "GENESIS_MISMATCH";
        }
        if (JsonCodec.getLong(payload, "difficulty", -1L) != chain.difficulty) {
            return "DIFFICULTY_MISMATCH";
        }
        long remoteInterval = JsonCodec.getLong(payload, "minBlockIntervalMs", chain.minBlockIntervalMs);
        if (remoteInterval != chain.minBlockIntervalMs) {
            return "BLOCK_INTERVAL_MISMATCH (remoto=" + remoteInterval + "ms)";
        }

        String pub = JsonCodec.getString(payload, "publicKey", null);
        String nid = JsonCodec.getString(payload, "nodeId", null);
        String challenge = JsonCodec.getString(payload, "challenge", null);
        String sig = JsonCodec.getString(payload, "signature", null);
        if (!CryptoUtil.isValidPublicKey(pub) || nid == null || challenge == null || challenge.length() < 16 || sig == null) {
            return "INVALID_PUBLIC_KEY";
        }
        if (!nid.equals(CryptoUtil.deriveNodeId(pub))) return "INVALID_NODE_ID";
        if (nid.equals(wallet.nodeId)) return "SELF_CONNECTION";

        String pinned = knownNodeKeys.get(nid);
        if (pinned != null && !pinned.equals(pub)) return "NODE_KEY_MISMATCH";

        Map<String, Object> signed = JsonCodec.obj();
        signed.put("protocol", JsonCodec.getString(payload, "protocol", ""));
        signed.put("nodeId", nid);
        signed.put("networkId", JsonCodec.getString(payload, "networkId", ""));
        signed.put("genesisHash", JsonCodec.getString(payload, "genesisHash", ""));
        signed.put("difficulty", JsonCodec.getLong(payload, "difficulty", 0L));
        if (payload.containsKey("minBlockIntervalMs")) {
            signed.put("minBlockIntervalMs", payload.get("minBlockIntervalMs"));
        }
        if (payload.containsKey("onionPublicKey")) {
            signed.put("onionPublicKey", payload.get("onionPublicKey"));
        }
        signed.put("challenge", challenge);
        if (!CryptoUtil.verifySignature(pub, signed, sig)) return "INVALID_SIGNATURE";

        knownNodeKeys.putIfAbsent(nid, pub);
        return null;
    }

    private void handleMessage(PeerConn peer, String text) {
        try {
            Map<String, Object> msg = JsonCodec.parseObject(text);
            String id = JsonCodec.getString(msg, "id", null);
            if (id != null && !seenMsgIds.add(id)) return;
            if (seenMsgIds.size() > 5000) seenMsgIds.clear();

            String type = JsonCodec.getString(msg, "type", "");
            Map<String, Object> payload = JsonCodec.getMap(msg, "payload");
            if (payload == null) payload = Collections.emptyMap();

            if ("ERROR".equals(type)) {
                handleError(payload);
                return;
            }
            if ("HELLO".equals(type)) {
                String bad = verifyRemoteHandshakeReason(payload);
                if (bad != null) {
                    lastEvent = "HELLO rechazado: " + bad;
                    peer.client.close(bad);
                    notifyListener();
                    return;
                }
                completeHandshake(peer, payload);
                send(peer, "HELLO_ACK", buildHandshakePayload());
                requestSync(peer);
                return;
            }
            if ("HELLO_ACK".equals(type)) {
                String bad = verifyRemoteHandshakeReason(payload);
                if (bad != null) {
                    lastEvent = "HELLO_ACK rechazado: " + bad;
                    peer.client.close(bad);
                    notifyListener();
                    return;
                }
                completeHandshake(peer, payload);
                requestSync(peer);
                return;
            }
            if (!peer.handshaked) return;

            switch (type) {
                case "GET_HEADERS":
                    handleGetHeaders(peer, payload);
                    break;
                case "GET_CHAIN":
                    handleGetChain(peer);
                    break;
                case "GET_MANIFEST":
                    handleGetManifest(peer, payload);
                    break;
                case "NEW_MANIFEST":
                    handleNewManifest(payload);
                    break;
                case "GET_CHUNK":
                    handleGetChunk(peer, payload);
                    break;
                case "NEW_CHUNK":
                    handleNewChunk(payload);
                    break;
                case "HEADERS":
                    handleHeaders(peer, payload);
                    break;
                case "CHAIN":
                    handleChain(peer, payload);
                    break;
                case "NEW_BLOCK":
                    handleNewBlock(peer, payload);
                    break;
                case "NEW_TX":
                    handleNewTx(payload);
                    break;
                case "PUBLIC_NAMES":
                    handlePublicNames(payload);
                    break;
                case "NAME_PROOF":
                    handleNameProof(payload);
                    break;
                case "MANIFEST":
                    handleManifest(payload);
                    break;
                case "CHUNK":
                    handleChunk(payload);
                    break;
                case "PEER_EXCHANGE":
                    handlePeerExchange(payload);
                    break;
                default:
                    break;
            }
        } catch (Exception ignored) {
        }
    }

    private void completeHandshake(PeerConn peer, Map<String, Object> payload) {
        peer.nodeId = JsonCodec.getString(payload, "nodeId", "");
        peer.publicKey = JsonCodec.getString(payload, "publicKey", "");
        peer.remoteMode = JsonCodec.getString(payload, "mode", "full");
        peer.remoteHeight = JsonCodec.getLong(payload, "chainHeight", 0L);
        peer.handshaked = true;
        lastEvent = "Conectado a " + peer.nodeId + " (altura remota #" + peer.remoteHeight + ")";
        if (modeStatus.fullStorageAllowed && chain.getChainHeight() > peer.remoteHeight && peer.remoteHeight >= 0) {
            Map<String, Object> tip = chain.getFullBlock(chain.getChainHeight());
            if (tip != null) send(peer, "NEW_BLOCK", buildNewBlockPayload(tip));
        }
        notifyListener();
    }

    private void syncAllPeers() {
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen()) {
                requestSync(p);
            }
        }
    }

    private void requestSync(PeerConn peer) {
        if ("full".equals(modeStatus.effectiveMode) && !"light".equals(peer.remoteMode)) {
            send(peer, "GET_CHAIN", JsonCodec.obj());
        } else {
            Map<String, Object> req = JsonCodec.obj();
            req.put("fromIndex", 0L);
            req.put("limit", 500L);
            req.put("requestId", CryptoUtil.randomHex(8));
            peer.pendingHeaders = new ArrayList<>();
            send(peer, "GET_HEADERS", req);
        }
    }

    public void requestPublicNames(PeerConn peer) {
        if (peer == null || !peer.handshaked || "light".equals(peer.remoteMode)) return;
        Map<String, Object> req = JsonCodec.obj();
        req.put("limit", 100L);
        req.put("requestId", CryptoUtil.randomHex(8));
        send(peer, "GET_PUBLIC_NAMES", req);
    }

    @SuppressWarnings("unchecked")
    private void handleHeaders(PeerConn peer, Map<String, Object> payload) {
        List<Object> list = JsonCodec.getList(payload, "headers");
        if (list == null) return;
        long fromIndex = JsonCodec.getLong(payload, "fromIndex", 0L);
        boolean hasMore = JsonCodec.getBoolean(payload, "hasMore", false);
        if (fromIndex == 0L || peer.pendingHeaders == null) {
            peer.pendingHeaders = new ArrayList<>();
        }
        for (Object item : list) {
            if (item instanceof Map) {
                peer.pendingHeaders.add((Map<String, Object>) item);
            }
        }
        if (hasMore && !list.isEmpty()) {
            Map<String, Object> next = JsonCodec.obj();
            next.put("fromIndex", fromIndex + list.size());
            next.put("limit", 500L);
            String reqId = JsonCodec.getString(payload, "requestId", null);
            if (reqId != null) next.put("requestId", reqId);
            send(peer, "GET_HEADERS", next);
        } else {
            List<Map<String, Object>> candidate = peer.pendingHeaders;
            peer.pendingHeaders = null;
            boolean updated = chain.replaceHeaders(candidate);
            if (updated) {
                lastEvent = "Cabeceras sincronizadas: #" + chain.getHeaderHeight();
                notifyPersist();
                notifyListener();
            }
            requestPublicNames(peer);
        }
    }

    @SuppressWarnings("unchecked")
    private void handleChain(PeerConn peer, Map<String, Object> payload) {
        List<Object> raw = JsonCodec.getList(payload, "chain");
        if (raw == null) return;
        List<Map<String, Object>> candidate = new ArrayList<>(raw.size());
        for (Object item : raw) {
            if (item instanceof Map) candidate.add((Map<String, Object>) item);
        }
        if (chain.replaceChain(candidate)) {
            lastEvent = "Cadena sincronizada: #" + chain.getChainHeight();
            notifyPersist();
            notifyListener();
        }
        requestPublicNames(peer);
    }

    private void handleNewTx(Map<String, Object> payload) {
        Map<String, Object> tx = JsonCodec.getMap(payload, "tx");
        if (tx == null) tx = payload;
        if (!ChainCore.verifyIncomingTxBasic(tx)) return;
        chain.queueTx(tx);
        String type = JsonCodec.getString(tx, "type", "");
        String name = JsonCodec.getString(tx, "name", "");
        lastEvent = "Tx en cola: " + type + (name.isEmpty() ? "" : " " + name);
        notifyListener();
    }

    private void handleNewBlock(PeerConn peer, Map<String, Object> payload) {
        Map<String, Object> block = JsonCodec.getMap(payload, "block");
        if (block == null) block = payload;
        if ("full".equals(modeStatus.effectiveMode)) {
            if (chain.addBlock(block)) {
                lastEvent = "Nuevo bloque #" + chain.getChainHeight();
                notifyPersist();
                requestPublicNames(peer);
                notifyListener();
            } else if (JsonCodec.getLong(block, "index", 0L) > chain.getChainHeight() + 1) {
                send(peer, "GET_CHAIN", JsonCodec.obj());
            }
        } else {
            if (chain.addHeader(block)) {
                lastEvent = "Nueva cabecera #" + chain.getHeaderHeight();
                notifyPersist();
                requestPublicNames(peer);
                notifyListener();
            } else if (JsonCodec.getLong(block, "index", 0L) > chain.getHeaderHeight() + 1) {
                requestSync(peer);
            }
        }
    }

    private void handlePublicNames(Map<String, Object> payload) {
        List<Object> entries = JsonCodec.getList(payload, "entries");
        if (entries == null) return;
        int verified = 0;
        for (Object item : entries) {
            if (!(item instanceof Map)) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) item;
            Map<String, Object> tx = JsonCodec.getMap(entry, "tx");
            int blockIndex = JsonCodec.getInt(entry, "blockIndex", -1);
            int txIndex = JsonCodec.getInt(entry, "txIndex", -1);
            List<Object> proof = JsonCodec.getList(entry, "merkleProof");
            if (chain.applyVerifiedNameProof(tx, blockIndex, txIndex, proof)) {
                verified++;
            }
        }
        if (verified > 0) {
            lastEvent = "Directorio .chain verificado: " + chain.listPublicDomains().size() + " enlaces";
            notifyPersist();
            notifyListener();
        }
    }

    private void handleNameProof(Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        CompletableFuture<Map<String, Object>> fut = reqId != null ? pendingName.remove(reqId) : null;
        if (fut != null) fut.complete(payload);
    }

    private void handleManifest(Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        CompletableFuture<Map<String, Object>> fut = reqId != null ? pendingManifest.remove(reqId) : null;
        if (fut != null) fut.complete(payload);
    }

    private void handleGetHeaders(PeerConn peer, Map<String, Object> payload) {
        int fromIndex = Math.max(0, JsonCodec.getInt(payload, "fromIndex", 0));
        int limit = Math.max(1, Math.min(JsonCodec.getInt(payload, "limit", 500), 500));
        List<Map<String, Object>> slice = chain.getHeadersSlice(fromIndex, limit);
        boolean hasMore = (fromIndex + slice.size()) <= chain.getHeaderHeight();
        Map<String, Object> out = JsonCodec.obj();
        out.put("headers", new ArrayList<Object>(slice));
        out.put("fromIndex", (long) fromIndex);
        out.put("hasMore", hasMore);
        String reqId = JsonCodec.getString(payload, "requestId", null);
        if (reqId != null) out.put("requestId", reqId);
        send(peer, "HEADERS", out);
    }

    private void handleGetChain(PeerConn peer) {
        if (!modeStatus.fullStorageAllowed) {
            Map<String, Object> err = JsonCodec.obj();
            err.put("errorType", "LIGHT_NODE_NO_FULL_CHAIN");
            err.put("reason", "LIGHT_NODE_NO_FULL_CHAIN");
            err.put("message", "Light node does not serve full chain");
            send(peer, "ERROR", err);
            return;
        }
        Map<String, Object> out = JsonCodec.obj();
        out.put("chain", new ArrayList<Object>(chain.getFullChainCopy()));
        send(peer, "CHAIN", out);
    }

    private void handleNewManifest(Map<String, Object> payload) {
        if (!modeStatus.fullStorageAllowed) return;
        String contentHash = JsonCodec.getString(payload, "contentHash", null);
        Map<String, Object> manifest = JsonCodec.getMap(payload, "manifest");
        if (CryptoUtil.isHash64(contentHash) && manifest != null) {
            chain.putManifest(contentHash, manifest, true);
        }
    }

    private void handleGetManifest(PeerConn peer, Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        if (!modeStatus.fullStorageAllowed) {
            sendErrorReply(peer, reqId, "LIGHT_NODE_NO_STORAGE", "Light node does not serve manifests");
            return;
        }
        String contentHash = JsonCodec.getString(payload, "contentHash", null);
        if (!CryptoUtil.isHash64(contentHash)) {
            sendErrorReply(peer, reqId, "INVALID_CONTENT_HASH", "Invalid contentHash");
            return;
        }
        Map<String, Object> manifest = chain.getManifest(contentHash);
        if (manifest != null) {
            Map<String, Object> out = JsonCodec.obj();
            out.put("contentHash", contentHash);
            out.put("manifest", manifest);
            out.put("originNodeId", wallet.nodeId);
            if (reqId != null) out.put("requestId", reqId);
            send(peer, "MANIFEST", out);
        }
    }

    private void handleNewChunk(Map<String, Object> payload) {
        if (!modeStatus.fullStorageAllowed) return;
        String hash = JsonCodec.getString(payload, "hash", null);
        String dataB64 = JsonCodec.getString(payload, "data", null);
        if (!CryptoUtil.isHash64(hash) || dataB64 == null) return;
        if (!chain.isChunkReferencedByManifest(hash)) return;
        try {
            byte[] buf = Base64.getDecoder().decode(dataB64);
            if (CryptoUtil.sha256Hex(buf).equals(hash)) {
                chain.putChunk(hash, buf, true);
            }
        } catch (Exception ignored) {
        }
    }

    private void handleGetChunk(PeerConn peer, Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        if (!modeStatus.fullStorageAllowed) {
            sendErrorReply(peer, reqId, "LIGHT_NODE_NO_STORAGE", "Light node does not serve chunks");
            return;
        }
        String hash = JsonCodec.getString(payload, "hash", null);
        if (!CryptoUtil.isHash64(hash) || !chain.isChunkReferencedByManifest(hash)) {
            sendErrorReply(peer, reqId, "CHUNK_NOT_IN_MANIFEST", "Chunk not referenced by any manifest");
            return;
        }
        byte[] buf = chain.getChunk(hash);
        if (buf != null) {
            Map<String, Object> out = JsonCodec.obj();
            out.put("hash", hash);
            out.put("data", Base64.getEncoder().encodeToString(buf));
            out.put("originNodeId", wallet.nodeId);
            if (reqId != null) out.put("requestId", reqId);
            send(peer, "CHUNK", out);
        }
    }

    private void sendErrorReply(PeerConn peer, String reqId, String reason, String msg) {
        Map<String, Object> err = JsonCodec.obj();
        err.put("errorType", reason);
        err.put("reason", reason);
        err.put("message", msg);
        if (reqId != null) err.put("requestId", reqId);
        send(peer, "ERROR", err);
    }

    private void handleChunk(Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        if (reqId == null) return;
        String expectedHash = pendingChunkExpectedHash.remove(reqId);
        CompletableFuture<byte[]> fut = pendingChunk.remove(reqId);
        if (fut == null) return;
        String hash = JsonCodec.getString(payload, "hash", "");
        String dataB64 = JsonCodec.getString(payload, "data", null);
        if (!hash.equals(expectedHash) || dataB64 == null) {
            fut.completeExceptionally(new IllegalArgumentException("Chunk hash mismatch"));
            return;
        }
        try {
            byte[] buf = Base64.getDecoder().decode(dataB64);
            if (!CryptoUtil.sha256Hex(buf).equals(expectedHash)) {
                fut.completeExceptionally(new IllegalArgumentException("Chunk SHA-256 verification failed"));
                return;
            }
            chain.putChunk(expectedHash, buf, modeStatus.fullStorageAllowed);
            fut.complete(buf);
        } catch (Exception e) {
            fut.completeExceptionally(e);
        }
    }

    private void handleError(Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        String reason = JsonCodec.getString(payload, "reason",
                JsonCodec.getString(payload, "errorType", "Peer error"));
        String detail = JsonCodec.getString(payload, "message", reason);
        if (reqId == null) {
            lastEvent = "Peer rechazo: " + reason + " (" + detail + ")";
            notifyListener();
            return;
        }
        CompletableFuture<Map<String, Object>> nf = pendingName.remove(reqId);
        if (nf != null) nf.completeExceptionally(new RuntimeException(reason));
        CompletableFuture<Map<String, Object>> mf = pendingManifest.remove(reqId);
        if (mf != null) mf.completeExceptionally(new RuntimeException(reason));
        pendingChunkExpectedHash.remove(reqId);
        CompletableFuture<byte[]> cf = pendingChunk.remove(reqId);
        if (cf != null) cf.completeExceptionally(new RuntimeException(reason));
    }

    private void handlePeerExchange(Map<String, Object> payload) {
        List<Object> list = JsonCodec.getList(payload, "peers");
        if (list == null) return;
        for (Object item : list) {
            if (!(item instanceof Map)) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) item;
            String ep = JsonCodec.getString(entry, "endpoint", null);
            if (ep != null && validateEndpointReason(ep) == null
                    && !bootstrapEndpoints.contains(ep) && bootstrapEndpoints.size() < 24) {
                bootstrapEndpoints.add(ep);
            }
        }
    }

    public Map<String, Object> resolveNameRecord(String rawName) {
        if (rawName == null) return null;
        String norm = rawName.trim().toLowerCase();
        if (!ChainCore.isValidVirtualName(norm)) return null;

        Map<String, Object> local = chain.resolveName(norm);
        List<PeerConn> sorted = getSortedFullPeers();
        long localHeight = chain.getHeaderHeight();
        boolean peerAhead = !sorted.isEmpty() && sorted.get(0).remoteHeight > localHeight;
        long verifiedAt = local != null ? JsonCodec.getLong(local, "verifiedAtMs", 0L) : 0L;
        boolean localFresh = local != null && !peerAhead && (System.currentTimeMillis() - verifiedAt < 5_000L);

        // If local cache is fresh and no peer has a newer block height, answer instantly from self!
        if (localFresh) {
            return local;
        }

        // Otherwise query peers ordered by highest synced height first, then lowest RTT (ping).
        for (PeerConn p : sorted) {
            try {
                String reqId = CryptoUtil.randomHex(8);
                CompletableFuture<Map<String, Object>> fut = new CompletableFuture<>();
                pendingName.put(reqId, fut);
                Map<String, Object> req = JsonCodec.obj();
                req.put("name", norm);
                req.put("requestId", reqId);
                send(p, "RESOLVE_NAME", req);
                Map<String, Object> res = fut.get(6, TimeUnit.SECONDS);
                if (JsonCodec.getBoolean(res, "found", false)) {
                    Map<String, Object> tx = JsonCodec.getMap(res, "tx");
                    int blockIndex = JsonCodec.getInt(res, "blockIndex", -1);
                    int txIndex = JsonCodec.getInt(res, "txIndex", -1);
                    List<Object> proof = JsonCodec.getList(res, "merkleProof");

                    // If peer has a newer block containing an UPDATE_NAME we haven't synced yet, pull headers first.
                    if (blockIndex > chain.getHeaderHeight()) {
                        requestSync(p);
                        long waitEnd = System.currentTimeMillis() + 2_500L;
                        while (System.currentTimeMillis() < waitEnd && blockIndex > chain.getHeaderHeight()) {
                            Thread.sleep(100L);
                        }
                    }

                    if (chain.applyVerifiedNameProof(tx, blockIndex, txIndex, proof)) {
                        notifyPersist();
                        return chain.resolveName(norm);
                    }
                    // If proof was rejected as older than our local record, keep the newer local record!
                    Map<String, Object> refreshed = chain.resolveName(norm);
                    if (refreshed != null) return refreshed;
                } else if (local == null) {
                    return null;
                }
            } catch (Exception ignored) {
            }
        }
        // Offline / peers unavailable fallback: return latest verified local record instead of empty.
        return chain.resolveName(norm);
    }

    public static final class PublishResult {
        public final String name;
        public final String txType;
        public final String txId;
        public final String contentHash;
        public final String encryptionKeyHex;
        public final double fee;
        public final int peersNotified;

        PublishResult(String name, String txType, String txId, String contentHash,
                      String encryptionKeyHex, double fee, int peersNotified) {
            this.name = name;
            this.txType = txType;
            this.txId = txId;
            this.contentHash = contentHash;
            this.encryptionKeyHex = encryptionKeyHex;
            this.fee = fee;
            this.peersNotified = peersNotified;
        }
    }

    /**
     * Encrypts HTML/text locally with AES-256-GCM, chunks at 64 KB with SHA-256,
     * builds & hashes the manifest identically to storage.js, signs REGISTER_NAME
     * or UPDATE_NAME with this wallet's ECDSA secp256k1 key, caches locally, and
     * broadcasts NEW_MANIFEST + NEW_CHUNK + NEW_TX to connected full peers.
     */
    public static final class TransferResult {
        public final String txId;
        public final String to;
        public final double amount;
        public final double fee;
        public final int peersNotified;

        TransferResult(String txId, String to, double amount, double fee, int peersNotified) {
            this.txId = txId;
            this.to = to;
            this.amount = amount;
            this.fee = fee;
            this.peersNotified = peersNotified;
        }
    }

    /**
     * Signs an ECDSA secp256k1 TRANSFER transaction, verifies available balance,
     * queues it in the local mempool, and broadcasts NEW_TX to connected peers.
     */
    public TransferResult sendTransfer(String toAddress, double amount, String note) {
        if (!ChainCore.isValidAddress(toAddress)) {
            throw new IllegalArgumentException("Direccion invalida (debe ser 40 caracteres hexadecimales)");
        }
        String normTo = toAddress.trim().toLowerCase();
        if (normTo.equals(wallet.address)) {
            throw new IllegalArgumentException("No puedes enviarte tokens a tu misma wallet");
        }
        double cleanAmount = ChainCore.roundCoins(amount);
        if (Double.isNaN(cleanAmount) || Double.isInfinite(cleanAmount) || cleanAmount <= 0.0) {
            throw new IllegalArgumentException("Escribe un monto valido mayor a 0");
        }
        int nonce = chain.getNextNonce(wallet.address);
        Map<String, Object> tx = ChainCore.buildSignedTransferTx(
                wallet, normTo, cleanAmount, note, nonce, System.currentTimeMillis());
        double fee = JsonCodec.getDouble(tx, "fee", 0.0);
        double totalNeed = ChainCore.roundCoins(cleanAmount + fee);
        double bal = chain.getBalance(wallet.address);
        if (bal + 1e-12 < totalNeed) {
            throw new IllegalStateException("Saldo insuficiente (tienes " + bal + ", necesitas " + totalNeed + " con gas=" + fee + ")");
        }
        chain.queueTx(tx);
        Map<String, Object> txMsg = JsonCodec.obj();
        txMsg.put("tx", tx);
        txMsg.put("ttl", 4L);
        List<Object> hops = new ArrayList<>();
        hops.add(wallet.nodeId);
        txMsg.put("hops", hops);
        broadcast("NEW_TX", txMsg);

        int peerCount = getHandshakedPeerCount();
        lastEvent = "TRANSFER enviado: -" + cleanAmount + " tokens (en cola para proximo bloque)";
        notifyPersist();
        notifyListener();
        return new TransferResult(JsonCodec.getString(tx, "id", ""), normTo, cleanAmount, fee, peerCount);
    }

    public Map<String, Object> getWalletLedger() {
        return chain.getWalletLedger(wallet.address);
    }

    public List<Map<String, Object>> getPendingTransactions() {
        return chain.getPendingTransactionsSummary(wallet.address);
    }

    public PublishResult publishDomain(String rawName, String title, String htmlOrText, boolean isPublic) {
        if (htmlOrText == null || htmlOrText.trim().isEmpty()) {
            throw new IllegalArgumentException("El contenido no puede estar vacio");
        }
        byte[] plainBytes = htmlOrText.getBytes(StandardCharsets.UTF_8);
        if (plainBytes.length > 512 * 1024) {
            throw new IllegalArgumentException("Archivo muy grande (max 512 KB en editor de texto; usa Carpeta para sitios de hasta 5 MB)");
        }
        String normPreview = rawName == null ? "" : rawName.trim().toLowerCase();
        if (!normPreview.contains(".") && !normPreview.isEmpty()) normPreview = normPreview + ".chain";
        String baseName = normPreview.endsWith(".chain") ? normPreview.substring(0, normPreview.length() - 6) : normPreview;
        String safeFile = baseName.replaceAll("[^a-z0-9._-]", "_") + ".html";
        return publishPayloadBytes(rawName, title, safeFile, plainBytes, isPublic, 1);
    }

    /**
     * Packs an entire site folder (HTML, CSS, images, icons, JSON databases) into an
     * encrypted AES-256-GCM mi-chain-site/1 bundle, chunks at 64 KB, signs REGISTER_NAME
     * or UPDATE_NAME, and broadcasts manifest + chunks + tx for all full nodes to back up.
     */
    public PublishResult publishSiteFolder(String rawName, String title, Map<String, byte[]> filesMap, boolean isPublic) {
        if (filesMap == null || filesMap.isEmpty()) {
            throw new IllegalArgumentException("La carpeta seleccionada esta vacia");
        }
        Map<String, Object> filesObj = JsonCodec.obj();
        List<String> keys = new ArrayList<>(filesMap.keySet());
        Collections.sort(keys);
        int count = 0;
        long totalBytes = 0L;
        for (String rawKey : keys) {
            String rel = normalizeSiteRelPath(rawKey);
            if (rel == null) continue;
            byte[] data = filesMap.get(rawKey);
            if (data == null) continue;
            if (count >= MAX_SITE_BUNDLE_FILES) {
                throw new IllegalArgumentException("Maximo " + MAX_SITE_BUNDLE_FILES + " archivos por carpeta");
            }
            totalBytes += data.length;
            if (totalBytes > MAX_SITE_BUNDLE_RAW_BYTES) {
                throw new IllegalArgumentException("La carpeta supera el limite de 5 MB en movil");
            }
            String baseName = rel.contains("/") ? rel.substring(rel.lastIndexOf('/') + 1) : rel;
            Map<String, Object> entry = JsonCodec.obj();
            entry.put("contentType", guessContentType(baseName, data));
            entry.put("size", (long) data.length);
            entry.put("sha256", CryptoUtil.sha256Hex(data));
            entry.put("encoding", "base64");
            entry.put("data", Base64.getEncoder().encodeToString(data));
            filesObj.put(rel, entry);
            count++;
        }
        if (count == 0) {
            throw new IllegalArgumentException("No se encontraron archivos validos en la carpeta");
        }
        String entryFile = "index.html";
        if (!filesObj.containsKey(entryFile)) {
            for (String k : filesObj.keySet()) {
                String low = k.toLowerCase();
                if (low.endsWith(".html") || low.endsWith(".htm")) {
                    entryFile = k;
                    break;
                }
            }
            if (!filesObj.containsKey(entryFile)) {
                entryFile = filesObj.keySet().iterator().next();
            }
        }
        Map<String, Object> bundle = JsonCodec.obj();
        bundle.put("type", SITE_BUNDLE_TYPE);
        bundle.put("entry", entryFile);
        bundle.put("fileCount", (long) count);
        bundle.put("totalBytes", totalBytes);
        bundle.put("files", filesObj);
        byte[] bundleBytes = JsonCodec.stringify(bundle).getBytes(StandardCharsets.UTF_8);
        return publishPayloadBytes(rawName, title, SITE_BUNDLE_FILENAME, bundleBytes, isPublic, count);
    }

    private PublishResult publishPayloadBytes(String rawName, String title, String safeFile,
                                              byte[] plainBytes, boolean isPublic, int siteFileCount) {
        if (rawName == null) throw new IllegalArgumentException("Escribe un nombre .chain");
        String norm = rawName.trim().toLowerCase();
        if (!norm.contains(".")) norm = norm + ".chain";
        if (!ChainCore.isValidVirtualName(norm)) {
            throw new IllegalArgumentException("Nombre .chain invalido: " + norm);
        }

        // Check existing ownership on confirmed state
        Map<String, Object> existing = resolveNameRecord(norm);
        String txType = "REGISTER_NAME";
        if (existing != null) {
            String owner = JsonCodec.getString(existing, "owner", "");
            if (!owner.equals(wallet.address)) {
                throw new IllegalStateException("Ese dominio ya pertenece a otra wallet (" + owner.substring(0, Math.min(10, owner.length())) + "...)");
            }
            txType = "UPDATE_NAME";
        }

        String originalHash = CryptoUtil.sha256Hex(plainBytes);
        String keyHex = CryptoUtil.randomHex(32);
        CryptoUtil.AesGcmResult enc = CryptoUtil.encryptAesGcm(plainBytes, keyHex);
        String encryptedHash = CryptoUtil.sha256Hex(enc.ciphertext);

        List<Object> chunkEntries = new ArrayList<>();
        List<byte[]> chunkBuffers = new ArrayList<>();
        int chunkSize = ChainCore.DEFAULT_CHUNK_SIZE;
        int idx = 0;
        for (int off = 0; off < enc.ciphertext.length; off += chunkSize) {
            int end = Math.min(off + chunkSize, enc.ciphertext.length);
            byte[] part = new byte[end - off];
            System.arraycopy(enc.ciphertext, off, part, 0, part.length);
            String chHash = CryptoUtil.sha256Hex(part);
            Map<String, Object> ce = JsonCodec.obj();
            ce.put("index", (long) idx++);
            ce.put("hash", chHash);
            ce.put("size", (long) part.length);
            chunkEntries.add(ce);
            chunkBuffers.add(part);
        }

        Map<String, Object> manifest = JsonCodec.obj();
        manifest.put("version", 1L);
        manifest.put("fileName", safeFile);
        manifest.put("algorithm", "aes-256-gcm");
        manifest.put("iv", enc.ivHex);
        manifest.put("authTag", enc.authTagHex);
        manifest.put("originalSize", (long) plainBytes.length);
        manifest.put("originalHash", originalHash);
        manifest.put("encryptedSize", (long) enc.ciphertext.length);
        manifest.put("encryptedHash", encryptedHash);
        manifest.put("chunkSize", (long) chunkSize);
        manifest.put("chunks", chunkEntries);

        String contentHash = CryptoUtil.hashData(manifest);

        Map<String, Object> txData = JsonCodec.obj();
        txData.put("fileName", safeFile);
        txData.put("originalSize", (long) plainBytes.length);
        txData.put("encryptedSize", (long) enc.ciphertext.length);
        txData.put("chunkCount", (long) chunkEntries.size());
        if (siteFileCount > 1 || SITE_BUNDLE_FILENAME.equals(safeFile)) {
            txData.put("isSiteBundle", true);
            txData.put("siteFileCount", (long) siteFileCount);
        }
        if (title != null && !title.trim().isEmpty()) {
            String cleanTitle = title.trim();
            if (cleanTitle.length() > 80) cleanTitle = cleanTitle.substring(0, 80);
            txData.put("title", cleanTitle);
        }
        if (isPublic) {
            txData.put("isPublic", true);
            txData.put("publicReadKey", keyHex);
        }

        int nonce = chain.getNextNonce(wallet.address);
        Map<String, Object> tx = ChainCore.buildSignedNameTx(
                wallet, txType, norm, contentHash, txData, nonce, System.currentTimeMillis());
        double fee = JsonCodec.getDouble(tx, "fee", 0.0);
        double bal = chain.getBalance(wallet.address);
        if (bal + 1e-12 < fee) {
            throw new IllegalStateException("Saldo insuficiente (tienes " + bal + " tokens, gas=" + fee + "). Mina 1 bloque o recibe tokens de tu PC.");
        }

        // Persist locally first (always keep our own published manifest/chunks on disk if possible)
        chain.putManifest(contentHash, manifest, true);
        for (int i = 0; i < chunkBuffers.size(); i++) {
            @SuppressWarnings("unchecked")
            Map<String, Object> ce = (Map<String, Object>) chunkEntries.get(i);
            chain.putChunk(JsonCodec.getString(ce, "hash", ""), chunkBuffers.get(i), true);
        }
        chain.queueTx(tx);

        // Broadcast manifest -> chunks -> signed tx to all handshaked full peers
        int peerCount = getSortedFullPeers().size();
        Map<String, Object> manMsg = JsonCodec.obj();
        manMsg.put("contentHash", contentHash);
        manMsg.put("manifest", manifest);
        manMsg.put("ttl", 4L);
        List<Object> manHops = new ArrayList<>();
        manHops.add(wallet.nodeId);
        manMsg.put("hops", manHops);
        broadcast("NEW_MANIFEST", manMsg);

        for (int i = 0; i < chunkBuffers.size(); i++) {
            @SuppressWarnings("unchecked")
            Map<String, Object> ce = (Map<String, Object>) chunkEntries.get(i);
            Map<String, Object> chMsg = JsonCodec.obj();
            chMsg.put("hash", JsonCodec.getString(ce, "hash", ""));
            chMsg.put("data", Base64.getEncoder().encodeToString(chunkBuffers.get(i)));
            chMsg.put("ttl", 4L);
            List<Object> chHops = new ArrayList<>();
            chHops.add(wallet.nodeId);
            chMsg.put("hops", chHops);
            broadcast("NEW_CHUNK", chMsg);
        }

        Map<String, Object> txMsg = JsonCodec.obj();
        txMsg.put("tx", tx);
        txMsg.put("ttl", 4L);
        List<Object> txHops = new ArrayList<>();
        txHops.add(wallet.nodeId);
        txMsg.put("hops", txHops);
        broadcast("NEW_TX", txMsg);

        lastEvent = txType + " enviado: " + norm + " (" + siteFileCount + " archivo(s), en cola)";
        notifyPersist();
        notifyListener();
        return new PublishResult(norm, txType, JsonCodec.getString(tx, "id", ""),
                contentHash, keyHex, fee, peerCount);
    }

    public static String normalizeSiteRelPath(String rawRel) {
        if (rawRel == null) return null;
        String cleaned = rawRel.replace('\\', '/').trim();
        while (cleaned.startsWith("/")) cleaned = cleaned.substring(1);
        while (cleaned.endsWith("/")) cleaned = cleaned.substring(0, cleaned.length() - 1);
        if (cleaned.isEmpty() || cleaned.length() > 240 || cleaned.indexOf('\0') >= 0) return null;
        String[] segs = cleaned.split("/");
        for (String seg : segs) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) return null;
            for (int i = 0; i < seg.length(); i++) {
                char c = seg.charAt(i);
                if (c < 0x20 || c == 0x7f || "<>:\"|?*".indexOf(c) >= 0) return null;
            }
        }
        return String.join("/", segs);
    }

    public List<Map<String, Object>> getBlocksPage(int offsetFromTop, int pageSize) {
        return chain.getBlocksPage(offsetFromTop, pageSize, wallet.address);
    }

    public List<Map<String, Object>> getPublicDomainsSorted() {
        List<Map<String, Object>> pubRaw = chain.listPublicDomains();
        pubRaw.sort(Comparator.comparing(m -> JsonCodec.getString(m, "name", "")));
        return pubRaw;
    }

    public ResolvedContent fetchDomainContent(String rawName, String optionalKeyHex) {
        return fetchDomainAsset(rawName, "", optionalKeyHex);
    }

    public ResolvedContent fetchDomainAsset(String rawName, String subPath, String optionalKeyHex) {
        Map<String, Object> rec = resolveNameRecord(rawName);
        if (rec == null) return null;

        try {
            return fetchRecordContent(rawName, rec, subPath, optionalKeyHex, false);
        } catch (IllegalStateException primaryErr) {
            // If the newest contentHash isn't replicated on any reachable peer yet, fall back to last verified version.
            Map<String, Object> prev = chain.resolvePreviousName(rawName);
            if (prev != null) {
                try {
                    return fetchRecordContent(rawName, prev, subPath, optionalKeyHex, true);
                } catch (Exception ignored) {
                }
            }
            throw primaryErr;
        }
    }

    private ResolvedContent fetchRecordContent(String rawName, Map<String, Object> rec,
                                               String subPath, String optionalKeyHex, boolean fallbackPrevious) {
        boolean isPublic = JsonCodec.getBoolean(rec, "isPublic", false);
        String keyHex = optionalKeyHex;
        if (keyHex == null || keyHex.isEmpty()) {
            if (!isPublic) {
                throw new SecurityException("PRIVATE_DOMAIN_REQUIRES_KEY");
            }
            keyHex = JsonCodec.getString(rec, "publicReadKey", null);
        }
        if (!CryptoUtil.isHexKey64(keyHex)) {
            throw new SecurityException("MISSING_DECRYPTION_KEY");
        }

        String contentHash = JsonCodec.getString(rec, "contentHash", null);
        Map<String, Object> manifest = fetchManifest(contentHash);
        if (manifest == null) {
            throw new IllegalStateException("MANIFEST_NOT_FOUND");
        }

        List<Object> chunks = JsonCodec.getList(manifest, "chunks");
        if (chunks == null) throw new IllegalStateException("INVALID_MANIFEST");
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        for (Object chObj : chunks) {
            @SuppressWarnings("unchecked")
            Map<String, Object> ch = (Map<String, Object>) chObj;
            String hash = JsonCodec.getString(ch, "hash", "");
            byte[] buf = fetchChunk(hash);
            if (buf == null) throw new IllegalStateException("CHUNK_UNAVAILABLE");
            encrypted.write(buf, 0, buf.length);
        }

        byte[] ciphertext = encrypted.toByteArray();
        String expectedEncHash = JsonCodec.getString(manifest, "encryptedHash", "");
        if (!CryptoUtil.sha256Hex(ciphertext).equals(expectedEncHash)) {
            throw new IllegalStateException("ENCRYPTED_HASH_MISMATCH");
        }
        byte[] plaintext = CryptoUtil.decryptAesGcm(
                ciphertext,
                keyHex,
                JsonCodec.getString(manifest, "iv", ""),
                JsonCodec.getString(manifest, "authTag", "")
        );
        String expectedOrigHash = JsonCodec.getString(manifest, "originalHash", "");
        if (!CryptoUtil.sha256Hex(plaintext).equals(expectedOrigHash)) {
            throw new IllegalStateException("ORIGINAL_HASH_MISMATCH");
        }

        String fileName = JsonCodec.getString(manifest, "fileName", "index.html");
        boolean candidateBundle = SITE_BUNDLE_FILENAME.equals(fileName)
                || (plaintext.length > 20 && plaintext[0] == '{');
        if (candidateBundle) {
            try {
                Map<String, Object> parsed = JsonCodec.parseObject(new String(plaintext, StandardCharsets.UTF_8));
                if (SITE_BUNDLE_TYPE.equals(JsonCodec.getString(parsed, "type", ""))) {
                    Map<String, Object> files = JsonCodec.getMap(parsed, "files");
                    if (files != null) {
                        String cleanSub = normalizeSiteRelPath(subPath);
                        String entry = JsonCodec.getString(parsed, "entry", "index.html");
                        if (!files.containsKey(entry) && !files.isEmpty()) {
                            entry = files.keySet().iterator().next();
                        }
                        String targetKey = cleanSub != null ? cleanSub : entry;
                        if (!files.containsKey(targetKey) && cleanSub != null && files.containsKey(cleanSub + "/index.html")) {
                            targetKey = cleanSub + "/index.html";
                        }
                        Map<String, Object> asset = JsonCodec.getMap(files, targetKey);
                        if (asset == null) {
                            return null;
                        }
                        String b64 = JsonCodec.getString(asset, "data", null);
                        if (b64 == null) return null;
                        byte[] assetBytes = Base64.getDecoder().decode(b64);
                        String expectedAssetSha = JsonCodec.getString(asset, "sha256", null);
                        if (expectedAssetSha != null && CryptoUtil.isHash64(expectedAssetSha)
                                && !CryptoUtil.sha256Hex(assetBytes).equals(expectedAssetSha)) {
                            throw new IllegalStateException("BUNDLE_ASSET_HASH_MISMATCH");
                        }
                        String baseName = targetKey.contains("/") ? targetKey.substring(targetKey.lastIndexOf('/') + 1) : targetKey;
                        String ct = JsonCodec.getString(asset, "contentType", guessContentType(baseName, assetBytes));
                        return new ResolvedContent(
                                JsonCodec.getString(rec, "name", rawName),
                                contentHash,
                                JsonCodec.getLong(rec, "blockIndex", 0L),
                                isPublic,
                                ct,
                                baseName,
                                assetBytes,
                                fallbackPrevious,
                                true
                        );
                    }
                }
            } catch (IllegalStateException ise) {
                throw ise;
            } catch (Exception ignored) {
            }
        }

        String contentType = guessContentType(fileName, plaintext);
        return new ResolvedContent(
                JsonCodec.getString(rec, "name", rawName),
                contentHash,
                JsonCodec.getLong(rec, "blockIndex", 0L),
                isPublic,
                contentType,
                fileName,
                plaintext,
                fallbackPrevious,
                false
        );
    }

    private Map<String, Object> fetchManifest(String contentHash) {
        Map<String, Object> cached = chain.getManifest(contentHash);
        if (cached != null) return cached;
        for (PeerConn p : getSortedFullPeers()) {
            try {
                String reqId = CryptoUtil.randomHex(8);
                CompletableFuture<Map<String, Object>> fut = new CompletableFuture<>();
                pendingManifest.put(reqId, fut);
                Map<String, Object> req = JsonCodec.obj();
                req.put("contentHash", contentHash);
                req.put("requestId", reqId);
                req.put("ttl", 3L);
                send(p, "GET_MANIFEST", req);
                Map<String, Object> res = fut.get(6, TimeUnit.SECONDS);
                Map<String, Object> manifest = JsonCodec.getMap(res, "manifest");
                if (manifest != null) {
                    chain.putManifest(contentHash, manifest, modeStatus.fullStorageAllowed);
                    return manifest;
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private byte[] fetchChunk(String hash) {
        byte[] cached = chain.getChunk(hash);
        if (cached != null) return cached;
        for (PeerConn p : getSortedFullPeers()) {
            try {
                String reqId = CryptoUtil.randomHex(8);
                CompletableFuture<byte[]> fut = new CompletableFuture<>();
                pendingChunkExpectedHash.put(reqId, hash);
                pendingChunk.put(reqId, fut);
                Map<String, Object> req = JsonCodec.obj();
                req.put("hash", hash);
                req.put("requestId", reqId);
                req.put("ttl", 3L);
                send(p, "GET_CHUNK", req);
                byte[] buf = fut.get(8, TimeUnit.SECONDS);
                if (buf != null) return buf;
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private List<PeerConn> getSortedFullPeers() {
        List<PeerConn> list = new ArrayList<>();
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen() && !"light".equals(p.remoteMode)) {
                list.add(p);
            }
        }
        // Freshness first (highest synced chain height), then fastest ping (lowest RTT).
        list.sort(Comparator.<PeerConn>comparingLong(p -> p.remoteHeight).reversed()
                .thenComparingDouble(p -> p.rttMs));
        return list;
    }

    public int getHandshakedPeerCount() {
        int count = 0;
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen()) count++;
        }
        return count;
    }

    public long getBlocksMinedCount() {
        return blocksMinedCount;
    }

    public String getLastEvent() {
        return lastEvent;
    }

    public List<String> getBootstrapTargets() {
        return new ArrayList<>(bootstrapEndpoints);
    }

    public List<String> getRejectedTargets() {
        return new ArrayList<>(rejectedTargets);
    }

    public Map<String, Object> getStatusSnapshot() {
        updateMiningStateLabel();
        long msNext = chain.getMsUntilNextBlock(System.currentTimeMillis());
        List<Object> peerSummaries = new ArrayList<>();
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen()) {
                Map<String, Object> ps = JsonCodec.obj();
                ps.put("nodeId", p.nodeId);
                ps.put("mode", p.remoteMode);
                ps.put("height", p.remoteHeight);
                ps.put("rttMs", p.rttMs >= 9000.0 ? -1L : Math.round(p.rttMs));
                peerSummaries.add(ps);
            }
        }

        List<Map<String, Object>> pubRaw = chain.listPublicDomains();
        List<Object> pubList = new ArrayList<>(pubRaw.size());
        for (Map<String, Object> rec : pubRaw) {
            Map<String, Object> item = JsonCodec.obj();
            item.put("name", JsonCodec.getString(rec, "name", ""));
            item.put("blockIndex", JsonCodec.getLong(rec, "blockIndex", 0L));
            item.put("contentHash", JsonCodec.getString(rec, "contentHash", ""));
            String title = JsonCodec.getString(rec, "title", null);
            if (title != null) item.put("title", title);
            item.put("isPublic", JsonCodec.getBoolean(rec, "isPublic", false));
            item.put("isMine", wallet.address.equals(JsonCodec.getString(rec, "owner", "")));
            pubList.add(item);
        }
        pubList.sort(Comparator.comparing(o -> JsonCodec.getString((Map<String, Object>) o, "name", "")));

        Map<String, Object> s = JsonCodec.obj();
        s.put("nodeId", wallet.nodeId);
        s.put("walletAddress", wallet.address);
        s.put("chainHeight", (long) chain.getHeaderHeight());
        s.put("nextBlockIndex", (long) chain.getHeaderHeight() + 1L);
        s.put("balance", chain.getBalance(wallet.address));
        s.put("miningReward", ChainCore.DEFAULT_MINING_REWARD);
        s.put("blockIntervalMs", chain.minBlockIntervalMs);
        s.put("blockIntervalLabel", ChainCore.formatIntervalLabel(chain.minBlockIntervalMs));
        s.put("msUntilNextBlock", msNext);
        s.put("nextBlockCountdown", ChainCore.formatDurationMs(msNext));
        s.put("miningState", miningState);
        s.put("miningTargetIndex", chain.currentMiningIndex);
        s.put("miningNonce", chain.currentMiningNonce);
        s.put("hashRateHps", chain.currentHashRateHps);
        s.put("peerCount", (long) peerSummaries.size());
        s.put("peers", peerSummaries);
        s.put("blocksMined", blocksMinedCount);
        s.put("cacheBytes", (long) chain.getChunkCacheBytes());
        s.put("publicDomainCount", (long) pubList.size());
        s.put("publicDomains", pubList);
        List<Map<String, Object>> pendingTxs = chain.getPendingTransactionsSummary(wallet.address);
        s.put("pendingCount", (long) pendingTxs.size());
        s.put("pendingTransactions", new ArrayList<Object>(pendingTxs));
        Map<String, Object> vps = getRotatingVpsStatus();
        s.put("bootstrapCount", (long) bootstrapEndpoints.size());
        s.put("lanDiscoveredCount", (long) lanDiscoveredCount);
        s.put("vps", vps);
        s.put("bootstrapTargets", new ArrayList<Object>(bootstrapEndpoints));
        s.put("rejectedTargets", new ArrayList<Object>(rejectedTargets));
        s.put("recentBlocks", new ArrayList<Object>(chain.getRecentBlocksSummary(12, wallet.address)));
        s.put("lastEvent", lastEvent);
        s.put("lastDialAttemptMs", lastDialAttemptMs);
        s.put("mode", modeStatus.toMap());
        return s;
    }

    private void send(PeerConn peer, String type, Map<String, Object> payload) {
        String id = CryptoUtil.randomHex(16);
        seenMsgIds.add(id);
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("type", type);
        env.put("id", id);
        env.put("payload", payload);
        env.put("timestamp", System.currentTimeMillis());
        peer.client.sendText(JsonCodec.stringify(env));
    }

    private void broadcast(String type, Map<String, Object> payload) {
        String id = CryptoUtil.randomHex(16);
        seenMsgIds.add(id);
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("type", type);
        env.put("id", id);
        env.put("payload", payload);
        env.put("timestamp", System.currentTimeMillis());
        String json = JsonCodec.stringify(env);
        for (PeerConn p : peers.values()) {
            if (p.handshaked && p.client.isOpen()) {
                p.client.sendText(json);
            }
        }
    }

    private Map<String, Object> buildNewBlockPayload(Map<String, Object> block) {
        Map<String, Object> out = JsonCodec.obj();
        out.put("block", block);
        out.put("ttl", 4L);
        List<Object> hops = new ArrayList<>();
        hops.add(wallet.nodeId);
        out.put("hops", hops);
        return out;
    }

    private String validateEndpointReason(String ep) {
        try {
            java.net.URI u = java.net.URI.create(ep);
            String sch = u.getScheme() != null ? u.getScheme().toLowerCase() : "";
            if (!"wss".equals(sch) && !"ws".equals(sch)) {
                return "Solo se permite canal cifrado (wss:// o token chain://)";
            }
            if ("ws".equals(sch) && !localMode) {
                return "ws:// sin cifrar bloqueado por seguridad (solo wss:// / chain://)";
            }
            String host = u.getHost();
            if (host == null || host.isEmpty()) {
                return "Falta host en el enlace cifrado";
            }
            if (!localMode && isPrivateHost(host) && !certPins.containsKey(ep)) {
                return "Direccion privada rechazada sin pin ECDSA";
            }
            return null;
        } catch (Exception ignored) {
            return "URL invalida";
        }
    }

    private static boolean isPrivateHost(String host) {
        String h = host.toLowerCase();
        if ("localhost".equals(h) || h.endsWith(".local") || h.endsWith(".internal")) return true;
        if (h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.")) {
            return true;
        }
        if (h.startsWith("172.")) {
            String[] parts = h.split("\\.");
            if (parts.length == 4) {
                try {
                    int b = Integer.parseInt(parts[1]);
                    return b >= 16 && b <= 31;
                } catch (NumberFormatException ignored) {
                }
            }
        }
        if (h.startsWith("100.")) {
            String[] parts = h.split("\\.");
            if (parts.length == 4) {
                try {
                    int b = Integer.parseInt(parts[1]);
                    return b >= 64 && b <= 127;
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return false;
    }

    private static String guessContentType(String fileName, byte[] data) {
        String lower = fileName.toLowerCase();
        if (lower.endsWith(".html") || lower.endsWith(".htm")) return "text/html; charset=utf-8";
        if (lower.endsWith(".json")) return "application/json; charset=utf-8";
        if (lower.endsWith(".txt") || lower.endsWith(".md") || lower.endsWith(".csv")) return "text/plain; charset=utf-8";
        if (lower.endsWith(".css")) return "text/css; charset=utf-8";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".gif")) return "image/gif";
        if (lower.endsWith(".webp")) return "image/webp";
        if (lower.endsWith(".ico")) return "image/x-icon";
        if (lower.endsWith(".woff2")) return "font/woff2";
        if (lower.endsWith(".woff")) return "font/woff";
        if (lower.endsWith(".ttf")) return "font/ttf";
        String head = new String(data, 0, Math.min(data.length, 64), StandardCharsets.UTF_8).trim().toLowerCase();
        if (head.startsWith("<!doctype html") || head.startsWith("<html")) return "text/html; charset=utf-8";
        return "application/octet-stream";
    }

    private void notifyListener() {
        StatusListener l = statusListener;
        if (l != null) l.onStatusChanged();
    }

    private void notifyPersist() {
        PersistListener pl = persistListener;
        if (pl != null) pl.onPersistNeeded();
    }
}
