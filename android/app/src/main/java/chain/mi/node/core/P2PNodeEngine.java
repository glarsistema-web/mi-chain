package chain.mi.node.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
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
 * Pure-Java hybrid P2P node speaking exact p2p-chain/1 protocol with Node.js peers:
 * - Signed ECDSA secp256k1 HELLO/HELLO_ACK with nodeId pinning
 * - GET_HEADERS / HEADERS (light mode) and GET_CHAIN / CHAIN + NEW_BLOCK + continuous mining (full mode)
 * - RESOLVE_NAME / NAME_PROOF with Merkle verification
 * - GET_MANIFEST / GET_CHUNK with SHA-256 verification and lowest-RTT peer selection + fallback
 * - Automatic reconnect with exponential backoff + live charging/Wi-Fi hybrid mode switching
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

    public static final class ResolvedContent {
        public final String name;
        public final String contentHash;
        public final long blockIndex;
        public final boolean isPublic;
        public final String contentType;
        public final String fileName;
        public final byte[] data;

        ResolvedContent(String name, String contentHash, long blockIndex, boolean isPublic,
                        String contentType, String fileName, byte[] data) {
            this.name = name;
            this.contentHash = contentHash;
            this.blockIndex = blockIndex;
            this.isPublic = isPublic;
            this.contentType = contentType;
            this.fileName = fileName;
            this.data = data;
        }
    }

    public interface StatusListener {
        void onStatusChanged();
    }

    public final Wallet wallet;
    public final ChainCore chain;
    public final WsClient.SocketProtector socketProtector;
    public final boolean localMode;

    private final List<String> bootstrapEndpoints = new CopyOnWriteArrayList<>();
    private final Map<String, PeerConn> peers = new ConcurrentHashMap<>();
    private final Map<String, String> knownNodeKeys = new ConcurrentHashMap<>();
    private final Set<String> seenMsgIds = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final Map<String, CompletableFuture<Map<String, Object>>> pendingName = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<Map<String, Object>>> pendingManifest = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<byte[]>> pendingChunk = new ConcurrentHashMap<>();
    private final Map<String, String> pendingChunkExpectedHash = new ConcurrentHashMap<>();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean miningStop = new AtomicBoolean(true);
    private volatile String configuredMode = HybridModePolicy.MODE_AUTO;
    private volatile String profile = HybridModePolicy.PROFILE_MOBILE;
    private volatile boolean charging = false;
    private volatile String networkType = "unknown";
    private volatile HybridModePolicy.Status modeStatus;
    private volatile Thread supervisorThread;
    private volatile Thread minerThread;
    private volatile StatusListener statusListener;
    private volatile long blocksMinedCount = 0L;
    private volatile String lastEvent = "Iniciando";

    public P2PNodeEngine(Wallet wallet, ChainCore chain, WsClient.SocketProtector socketProtector, boolean localMode) {
        this.wallet = wallet;
        this.chain = chain;
        this.socketProtector = socketProtector;
        this.localMode = localMode;
        this.modeStatus = HybridModePolicy.evaluate(profile, configuredMode, charging, networkType);
    }

    public void setStatusListener(StatusListener listener) {
        this.statusListener = listener;
    }

    public void setBootstrapTargets(List<String> endpoints) {
        bootstrapEndpoints.clear();
        if (endpoints != null) {
            for (String ep : endpoints) {
                if (ep != null && !ep.trim().isEmpty() && isAllowedEndpoint(ep.trim())) {
                    bootstrapEndpoints.add(ep.trim());
                }
            }
        }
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
            miningStop.set(true);
        } else if (running.get()) {
            ensureMinerRunning();
        }
        if (!prevEffective.equals(next.effectiveMode)) {
            lastEvent = "Modo -> " + next.effectiveMode + " (" + next.reason + ")";
            syncAllPeers();
        }
        notifyListener();
        return next;
    }

    public HybridModePolicy.Status getModeStatus() {
        return modeStatus;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) return;
        lastEvent = "Conectando a la red P2P";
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
        miningStop.set(true);
        lastEvent = "Detenido";
        for (PeerConn p : peers.values()) {
            p.client.close("Node stopping");
        }
        peers.clear();
        if (supervisorThread != null) supervisorThread.interrupt();
        if (minerThread != null) minerThread.interrupt();
        notifyListener();
    }

    private void ensureMinerRunning() {
        if (!running.get() || !modeStatus.miningAllowed) return;
        Thread existing = minerThread;
        if (existing != null && existing.isAlive()) return;
        miningStop.set(false);
        minerThread = new Thread(this::minerLoop, "mi-chain-miner");
        minerThread.setDaemon(true);
        minerThread.setPriority(Thread.MIN_PRIORITY);
        minerThread.start();
    }

    private void minerLoop() {
        while (running.get() && modeStatus.miningAllowed && !miningStop.get()) {
            try {
                // In full mode, wait until we've had a chance to sync chain tip.
                long waitMs = chain.getMsUntilNextBlock(System.currentTimeMillis());
                if (waitMs > 0L) {
                    Thread.sleep(Math.min(waitMs, 5_000L));
                    continue;
                }
                Map<String, Object> mined = chain.mineNextBlock(wallet.address, miningStop);
                if (mined != null) {
                    blocksMinedCount++;
                    lastEvent = "Bloque #" + JsonCodec.getLong(mined, "index", 0L) + " minado (+2 tokens)";
                    broadcast("NEW_BLOCK", buildNewBlockPayload(mined));
                    notifyListener();
                } else {
                    Thread.sleep(500L);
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
    }

    private void supervisorLoop() {
        long backoffMs = 2_000L;
        int pingTick = 0;
        while (running.get()) {
            try {
                boolean connectedAny = false;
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
                if (connectedAny) {
                    backoffMs = 2_000L;
                } else {
                    backoffMs = Math.min(backoffMs * 2L, 30_000L);
                }
                Thread.sleep(connectedAny ? 5_000L : backoffMs);
            } catch (InterruptedException ignored) {
                break;
            } catch (Exception ignored) {
            }
        }
    }

    private void dial(String endpoint) {
        if (!running.get() || !isAllowedEndpoint(endpoint)) return;
        final PeerConn[] holder = new PeerConn[1];
        WsClient ws = new WsClient(endpoint, socketProtector, new WsClient.Listener() {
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
                lastEvent = "Peer desconectado";
                notifyListener();
            }
        });
        PeerConn conn = new PeerConn(endpoint, ws);
        holder[0] = conn;
        peers.put(endpoint, conn);
        try {
            ws.connect(8_000);
            send(conn, "HELLO", buildHandshakePayload());
            lastEvent = "Handshake enviado";
        } catch (Exception e) {
            peers.remove(endpoint);
            lastEvent = "Sin conexion a " + endpoint;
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

    private boolean verifyRemoteHandshake(Map<String, Object> payload) {
        if (!ChainCore.PROTOCOL_VERSION.equals(JsonCodec.getString(payload, "protocol", ""))) return false;
        if (!chain.networkId.equals(JsonCodec.getString(payload, "networkId", ""))) return false;
        if (!chain.genesisHash.equals(JsonCodec.getString(payload, "genesisHash", ""))) return false;
        if (JsonCodec.getLong(payload, "difficulty", -1L) != chain.difficulty) return false;
        long remoteInterval = JsonCodec.getLong(payload, "minBlockIntervalMs", chain.minBlockIntervalMs);
        if (remoteInterval != chain.minBlockIntervalMs) return false;

        String pub = JsonCodec.getString(payload, "publicKey", null);
        String nid = JsonCodec.getString(payload, "nodeId", null);
        String challenge = JsonCodec.getString(payload, "challenge", null);
        String sig = JsonCodec.getString(payload, "signature", null);
        if (!CryptoUtil.isValidPublicKey(pub) || nid == null || challenge == null || challenge.length() < 16 || sig == null) {
            return false;
        }
        if (!nid.equals(CryptoUtil.deriveNodeId(pub)) || nid.equals(wallet.nodeId)) return false;

        String pinned = knownNodeKeys.get(nid);
        if (pinned != null && !pinned.equals(pub)) return false;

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
        if (!CryptoUtil.verifySignature(pub, signed, sig)) return false;

        knownNodeKeys.putIfAbsent(nid, pub);
        return true;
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

            if ("HELLO".equals(type)) {
                if (!verifyRemoteHandshake(payload)) {
                    peer.client.close("Invalid HELLO");
                    return;
                }
                completeHandshake(peer, payload);
                send(peer, "HELLO_ACK", buildHandshakePayload());
                requestSync(peer);
                return;
            }
            if ("HELLO_ACK".equals(type)) {
                if (!verifyRemoteHandshake(payload)) {
                    peer.client.close("Invalid HELLO_ACK");
                    return;
                }
                completeHandshake(peer, payload);
                requestSync(peer);
                return;
            }
            if (!peer.handshaked) return;

            switch (type) {
                case "HEADERS":
                    handleHeaders(peer, payload);
                    break;
                case "CHAIN":
                    handleChain(payload);
                    break;
                case "NEW_BLOCK":
                    handleNewBlock(peer, payload);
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
                case "ERROR":
                    handleError(payload);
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
        lastEvent = "Conectado a " + peer.nodeId;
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
            if (chain.replaceHeaders(candidate)) {
                lastEvent = "Cabeceras sincronizadas: #" + chain.getHeaderHeight();
                notifyListener();
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void handleChain(Map<String, Object> payload) {
        List<Object> raw = JsonCodec.getList(payload, "chain");
        if (raw == null) return;
        List<Map<String, Object>> candidate = new ArrayList<>(raw.size());
        for (Object item : raw) {
            if (item instanceof Map) candidate.add((Map<String, Object>) item);
        }
        if (chain.replaceChain(candidate)) {
            lastEvent = "Cadena sincronizada: #" + chain.getChainHeight();
            notifyListener();
        }
    }

    private void handleNewBlock(PeerConn peer, Map<String, Object> payload) {
        Map<String, Object> block = JsonCodec.getMap(payload, "block");
        if (block == null) block = payload;
        if ("full".equals(modeStatus.effectiveMode)) {
            if (chain.addBlock(block)) {
                lastEvent = "Nuevo bloque #" + chain.getChainHeight();
                notifyListener();
            } else if (JsonCodec.getLong(block, "index", 0L) > chain.getChainHeight() + 1) {
                send(peer, "GET_CHAIN", JsonCodec.obj());
            }
        } else {
            if (chain.addHeader(block)) {
                lastEvent = "Nueva cabecera #" + chain.getHeaderHeight();
                notifyListener();
            } else if (JsonCodec.getLong(block, "index", 0L) > chain.getHeaderHeight() + 1) {
                requestSync(peer);
            }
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
            chain.putChunk(expectedHash, buf);
            fut.complete(buf);
        } catch (Exception e) {
            fut.completeExceptionally(e);
        }
    }

    private void handleError(Map<String, Object> payload) {
        String reqId = JsonCodec.getString(payload, "requestId", null);
        if (reqId == null) return;
        String reason = JsonCodec.getString(payload, "reason", "Peer error");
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
            if (ep != null && isAllowedEndpoint(ep) && !bootstrapEndpoints.contains(ep) && bootstrapEndpoints.size() < 24) {
                bootstrapEndpoints.add(ep);
            }
        }
    }

    public Map<String, Object> resolveNameRecord(String rawName) {
        if (rawName == null) return null;
        String norm = rawName.trim().toLowerCase();
        if (!ChainCore.isValidVirtualName(norm)) return null;
        Map<String, Object> local = chain.resolveName(norm);
        if (local != null) return local;

        for (PeerConn p : getSortedFullPeers()) {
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
                    if (chain.applyVerifiedNameProof(tx, blockIndex, txIndex, proof)) {
                        return chain.resolveName(norm);
                    }
                } else {
                    return null;
                }
            } catch (Exception ignored) {
                // Fallback to next full peer.
            }
        }
        return null;
    }

    public ResolvedContent fetchDomainContent(String rawName, String optionalKeyHex) {
        Map<String, Object> rec = resolveNameRecord(rawName);
        if (rec == null) return null;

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
        String contentType = guessContentType(fileName, plaintext);
        return new ResolvedContent(
                JsonCodec.getString(rec, "name", rawName),
                contentHash,
                JsonCodec.getLong(rec, "blockIndex", 0L),
                isPublic,
                contentType,
                fileName,
                plaintext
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
                    chain.putManifest(contentHash, manifest);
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
        list.sort(Comparator.comparingDouble(p -> p.rttMs));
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

    public Map<String, Object> getStatusSnapshot() {
        Map<String, Object> s = JsonCodec.obj();
        s.put("nodeId", wallet.nodeId);
        s.put("walletAddress", wallet.address);
        s.put("chainHeight", (long) chain.getHeaderHeight());
        s.put("balance", chain.getBalance(wallet.address));
        s.put("peerCount", (long) getHandshakedPeerCount());
        s.put("blocksMined", blocksMinedCount);
        s.put("msUntilNextBlock", chain.getMsUntilNextBlock(System.currentTimeMillis()));
        s.put("cacheBytes", (long) chain.getChunkCacheBytes());
        s.put("lastEvent", lastEvent);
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

    private boolean isAllowedEndpoint(String ep) {
        try {
            java.net.URI u = java.net.URI.create(ep);
            String sch = u.getScheme() != null ? u.getScheme().toLowerCase() : "";
            if (!"wss".equals(sch) && !(localMode && "ws".equals(sch))) {
                return false;
            }
            String host = u.getHost();
            if (host == null || host.isEmpty()) return false;
            if (!localMode && isPrivateHost(host)) return false;
            return true;
        } catch (Exception ignored) {
            return false;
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
        if (lower.endsWith(".txt") || lower.endsWith(".md")) return "text/plain; charset=utf-8";
        if (lower.endsWith(".css")) return "text/css; charset=utf-8";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        String head = new String(data, 0, Math.min(data.length, 64), StandardCharsets.UTF_8).trim().toLowerCase();
        if (head.startsWith("<!doctype html") || head.startsWith("<html")) return "text/html; charset=utf-8";
        return "text/plain; charset=utf-8";
    }

    private void notifyListener() {
        StatusListener l = statusListener;
        if (l != null) l.onStatusChanged();
    }
}
