package chain.mi.node.core;

import java.io.File;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Core blockchain model, header v2 PoW hashing, Merkle proof verification,
 * mining (2 tokens / 20 min default) with live telemetry, disk persistence,
 * and bounded LRU/TTL manifest+chunk cache.
 */
public final class ChainCore {
    public static final String PROTOCOL_VERSION = "p2p-chain/1";
    public static final String DEFAULT_NETWORK_ID = "local-ipv4-testnet";
    public static final long DEFAULT_GENESIS_TIMESTAMP = 1700000000000L;
    public static final int DEFAULT_DIFFICULTY = 3;
    public static final long DEFAULT_BLOCK_INTERVAL_MS = 20L * 60L * 1000L;
    public static final double DEFAULT_MINING_REWARD = 2.0;
    public static final int MAX_REWARD_SPLITS = 32;
    public static final double DEFAULT_GAS_PRICE = 0.00001;
    public static final long DEFAULT_GAS_PER_BYTE = 10L;
    public static final long BASE_GAS_TRANSFER = 210L;
    public static final long BASE_GAS_REGISTER_NAME = 500L;
    public static final long BASE_GAS_UPDATE_NAME = 300L;
    public static final int DEFAULT_CHUNK_SIZE = 65536;
    public static final long MAX_BACKWARDS_DRIFT_MS = 60_000L;
    public static final String ZERO_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    private static final Pattern ADDRESS_RE = Pattern.compile("^[a-f0-9]{40}$");
    private static final Pattern VIRTUAL_NAME_RE = Pattern.compile("^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$");
    private static final Pattern IPV4_RE = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final int MAX_CACHE_BYTES = 16 * 1024 * 1024;
    private static final long CACHE_TTL_MS = 10L * 60L * 1000L;

    public final int difficulty;
    public final long minBlockIntervalMs;
    public final String networkId;
    public final Map<String, Object> genesisBlock;
    public final String genesisHash;

    private final List<Map<String, Object>> headers = new ArrayList<>();
    private final List<Map<String, Object>> fullChain = new ArrayList<>();
    private final Map<String, Map<String, Object>> mempool = new LinkedHashMap<>();
    private final Map<String, Map<String, Object>> names = new LinkedHashMap<>();
    private final Map<String, Map<String, Object>> previousNames = new LinkedHashMap<>();
    private final Map<String, Double> balances = new HashMap<>();
    private final Map<String, Map<String, Object>> manifests = new LinkedHashMap<>();
    private final LinkedHashMap<String, CacheEntry> chunkCache = new LinkedHashMap<>(64, 0.75f, true);
    private int chunkCacheBytes = 0;
    private volatile File storageDir = null;

    // Live mining telemetry (read by UI & portal)
    public volatile boolean currentlyHashing = false;
    public volatile long currentMiningIndex = 0L;
    public volatile long currentMiningNonce = 0L;
    public volatile long currentHashRateHps = 0L;

    private static final class CacheEntry {
        final byte[] data;
        final long storedAt;

        CacheEntry(byte[] data, long storedAt) {
            this.data = data;
            this.storedAt = storedAt;
        }
    }

    public ChainCore(String networkId, int difficulty, long minBlockIntervalMs) {
        this.networkId = (networkId == null || networkId.trim().isEmpty()) ? DEFAULT_NETWORK_ID : networkId.trim();
        this.difficulty = Math.max(0, difficulty);
        this.minBlockIntervalMs = Math.max(0L, minBlockIntervalMs);
        this.genesisBlock = buildGenesisBlock();
        this.genesisHash = JsonCodec.getString(genesisBlock, "hash", ZERO_HASH);
        this.fullChain.add(genesisBlock);
        this.headers.add(extractHeader(genesisBlock));
    }

    public static String formatDurationMs(long ms) {
        long safe = Math.max(0L, ms);
        if (safe == 0L) return "listo ahora";
        long totalSec = (safe + 999L) / 1000L;
        long hrs = totalSec / 3600L;
        long mins = (totalSec % 3600L) / 60L;
        long secs = totalSec % 60L;
        if (hrs > 0L) return hrs + "h " + mins + "m";
        if (mins > 0L) return mins + "m " + secs + "s";
        return secs + "s";
    }

    public static String formatIntervalLabel(long ms) {
        if (ms <= 0L) return "sin espera";
        if (ms % 60_000L == 0L) return (ms / 60_000L) + " min";
        return formatDurationMs(ms);
    }

    public static Map<String, Object> buildGenesisBlock() {
        List<Object> txs = Collections.emptyList();
        String merkleRoot = computeMerkleRoot(txs);
        Map<String, Object> block = JsonCodec.obj();
        block.put("index", 0L);
        block.put("timestamp", DEFAULT_GENESIS_TIMESTAMP);
        block.put("transactions", txs);
        block.put("previousHash", ZERO_HASH);
        block.put("nonce", 0L);
        block.put("difficulty", 0L);
        block.put("merkleRoot", merkleRoot);
        block.put("hash", calculateBlockHashV1(block));
        return block;
    }

    public static boolean isValidAddress(String addr) {
        return addr != null && ADDRESS_RE.matcher(addr.trim().toLowerCase()).matches();
    }

    public static boolean isValidVirtualName(String name) {
        if (name == null) return false;
        String norm = name.trim().toLowerCase();
        if (norm.isEmpty() || norm.length() > 63) return false;
        if (norm.contains("..") || norm.contains(":")) return false;
        if (!VIRTUAL_NAME_RE.matcher(norm).matches()) return false;
        if (IPV4_RE.matcher(norm).matches()) {
            String[] parts = norm.split("\\.");
            boolean allOctet = true;
            for (String p : parts) {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) {
                    allOctet = false;
                    break;
                }
            }
            if (allOctet) return false;
        }
        for (String label : norm.split("\\.")) {
            if (label.isEmpty() || label.startsWith("-") || label.endsWith("-")) {
                return false;
            }
        }
        return true;
    }

    public static String computeMerkleRoot(List<Object> txs) {
        if (txs == null || txs.isEmpty()) {
            return CryptoUtil.hashData("");
        }
        List<String> level = new ArrayList<>(txs.size());
        for (Object item : txs) {
            @SuppressWarnings("unchecked")
            Map<String, Object> tx = (Map<String, Object>) item;
            String id = JsonCodec.getString(tx, "id", null);
            if (id == null || id.isEmpty()) {
                id = calculateTxId(tx);
            }
            level.add(id);
        }
        while (level.size() > 1) {
            List<String> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                String left = level.get(i);
                String right = (i + 1 < level.size()) ? level.get(i + 1) : left;
                next.add(CryptoUtil.hashData(left + right));
            }
            level = next;
        }
        return level.get(0);
    }

    public static boolean verifyMerkleProof(String txId, String merkleRoot, List<Object> proof, int txIndex) {
        if (!CryptoUtil.isHash64(txId) || !CryptoUtil.isHash64(merkleRoot) || proof == null || txIndex < 0) {
            return false;
        }
        String current = txId;
        int idx = txIndex;
        for (Object stepObj : proof) {
            if (!(stepObj instanceof Map)) return false;
            @SuppressWarnings("unchecked")
            Map<String, Object> step = (Map<String, Object>) stepObj;
            String side = JsonCodec.getString(step, "side", null);
            String hash = JsonCodec.getString(step, "hash", null);
            if (!CryptoUtil.isHash64(hash)) return false;
            String expectedSide = (idx % 2 == 0) ? "right" : "left";
            if (!expectedSide.equals(side)) return false;
            current = "left".equals(side)
                    ? CryptoUtil.hashData(hash + current)
                    : CryptoUtil.hashData(current + hash);
            idx /= 2;
        }
        return idx == 0 && current.equals(merkleRoot);
    }

    public static Map<String, Object> txSigningPayload(Map<String, Object> tx) {
        String type = JsonCodec.getString(tx, "type", "");
        boolean isReward = "REWARD".equals(type);
        String name = JsonCodec.getString(tx, "name", null);
        if (name != null) {
            name = name.trim().toLowerCase();
            if (name.isEmpty()) name = null;
        }
        String contentHash = JsonCodec.getString(tx, "contentHash", null);
        if (contentHash != null) {
            contentHash = contentHash.trim().toLowerCase();
            if (contentHash.isEmpty()) contentHash = null;
        }
        Map<String, Object> base = JsonCodec.obj();
        base.put("type", type);
        base.put("from", isReward ? "NETWORK" : tx.get("from"));
        base.put("to", tx.get("to"));
        base.put("amount", tx.containsKey("amount") && tx.get("amount") != null ? tx.get("amount") : 0L);
        base.put("name", name);
        base.put("contentHash", contentHash);
        base.put("data", tx.containsKey("data") ? tx.get("data") : null);
        base.put("nonce", tx.containsKey("nonce") && tx.get("nonce") != null ? tx.get("nonce") : 0L);
        base.put("timestamp", tx.containsKey("timestamp") && tx.get("timestamp") != null ? tx.get("timestamp") : 0L);
        base.put("publicKey", isReward ? null : tx.get("publicKey"));
        base.put("byteSize", tx.containsKey("byteSize") && tx.get("byteSize") != null ? tx.get("byteSize") : 0L);
        base.put("gas", tx.containsKey("gas") && tx.get("gas") != null ? tx.get("gas") : 0L);
        base.put("gasPrice", tx.containsKey("gasPrice") && tx.get("gasPrice") != null ? tx.get("gasPrice") : DEFAULT_GAS_PRICE);
        base.put("fee", tx.containsKey("fee") && tx.get("fee") != null ? tx.get("fee") : 0L);
        return base;
    }

    public static String calculateTxId(Map<String, Object> tx) {
        return CryptoUtil.hashData(txSigningPayload(tx));
    }

    public static String calculateHeaderHashV2(Map<String, Object> header) {
        Map<String, Object> body = JsonCodec.obj();
        body.put("headerVersion", 2L);
        body.put("index", JsonCodec.getLong(header, "index", 0L));
        body.put("timestamp", JsonCodec.getLong(header, "timestamp", 0L));
        body.put("previousHash", JsonCodec.getString(header, "previousHash", ZERO_HASH));
        body.put("merkleRoot", JsonCodec.getString(header, "merkleRoot", ZERO_HASH));
        body.put("nonce", JsonCodec.getLong(header, "nonce", 0L));
        body.put("difficulty", JsonCodec.getLong(header, "difficulty", 0L));
        return CryptoUtil.hashData(body);
    }

    public static String calculateBlockHashV1(Map<String, Object> block) {
        Map<String, Object> body = JsonCodec.obj();
        body.put("index", JsonCodec.getLong(block, "index", 0L));
        body.put("timestamp", JsonCodec.getLong(block, "timestamp", 0L));
        body.put("previousHash", JsonCodec.getString(block, "previousHash", ZERO_HASH));
        body.put("merkleRoot", JsonCodec.getString(block, "merkleRoot", ZERO_HASH));
        body.put("nonce", JsonCodec.getLong(block, "nonce", 0L));
        body.put("difficulty", JsonCodec.getLong(block, "difficulty", 0L));
        List<Object> txs = JsonCodec.getList(block, "transactions");
        body.put("transactions", txs != null ? txs : Collections.emptyList());
        return CryptoUtil.hashData(body);
    }

    public static String calculateBlockHash(Map<String, Object> block) {
        long index = JsonCodec.getLong(block, "index", 0L);
        long ver = JsonCodec.getLong(block, "headerVersion", 1L);
        if (index > 0 && ver == 2L) {
            return calculateHeaderHashV2(block);
        }
        return calculateBlockHashV1(block);
    }

    public static Map<String, Object> extractHeader(Map<String, Object> block) {
        long index = JsonCodec.getLong(block, "index", 0L);
        long ver = index == 0 ? 1L : (JsonCodec.getLong(block, "headerVersion", 1L) == 2L ? 2L : 1L);
        List<Object> txs = JsonCodec.getList(block, "transactions");
        long txCount = txs != null ? txs.size() : JsonCodec.getLong(block, "txCount", 0L);
        Map<String, Object> hdr = JsonCodec.obj();
        hdr.put("headerVersion", ver);
        hdr.put("index", index);
        hdr.put("timestamp", JsonCodec.getLong(block, "timestamp", 0L));
        hdr.put("previousHash", JsonCodec.getString(block, "previousHash", ZERO_HASH));
        hdr.put("merkleRoot", JsonCodec.getString(block, "merkleRoot", ZERO_HASH));
        hdr.put("nonce", JsonCodec.getLong(block, "nonce", 0L));
        hdr.put("difficulty", JsonCodec.getLong(block, "difficulty", 0L));
        hdr.put("hash", JsonCodec.getString(block, "hash", ""));
        hdr.put("txCount", txCount);
        if (index > 0 && ver != 2L && txs != null) {
            hdr.put("transactions", txs);
        }
        return hdr;
    }

    public static String targetPrefix(int diff) {
        if (diff <= 0) return "";
        StringBuilder sb = new StringBuilder(diff);
        for (int i = 0; i < diff; i++) sb.append('0');
        return sb.toString();
    }

    public static BigInteger cumulativeWork(List<Map<String, Object>> chainOrHeaders) {
        BigInteger total = BigInteger.ZERO;
        for (Map<String, Object> b : chainOrHeaders) {
            int diff = (int) Math.max(0L, JsonCodec.getLong(b, "difficulty", 0L));
            total = total.add(BigInteger.ONE.shiftLeft(diff * 4));
        }
        return total;
    }

    public synchronized int getHeaderHeight() {
        return headers.size() - 1;
    }

    public synchronized int getChainHeight() {
        return fullChain.size() - 1;
    }

    public synchronized Map<String, Object> getHeader(int index) {
        if (index < 0 || index >= headers.size()) return null;
        return headers.get(index);
    }

    public synchronized Map<String, Object> getFullBlock(int index) {
        if (index < 0 || index >= fullChain.size()) return null;
        return fullChain.get(index);
    }

    public synchronized List<Map<String, Object>> getHeadersSlice(int fromIndex, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        int start = Math.max(0, fromIndex);
        int end = Math.min(headers.size(), start + Math.max(1, Math.min(limit, 500)));
        for (int i = start; i < end; i++) {
            out.add(headers.get(i));
        }
        return out;
    }

    public synchronized List<Map<String, Object>> getFullChainCopy() {
        return new ArrayList<>(fullChain);
    }

    public synchronized Map<String, Object> resolvePreviousName(String rawName) {
        if (rawName == null) return null;
        return previousNames.get(rawName.trim().toLowerCase());
    }

    public synchronized boolean isChunkReferencedByManifest(String hash) {
        if (!CryptoUtil.isHash64(hash)) return false;
        for (Map<String, Object> m : manifests.values()) {
            List<Object> chunks = JsonCodec.getList(m, "chunks");
            if (chunks == null) continue;
            for (Object item : chunks) {
                if (item instanceof Map) {
                    @SuppressWarnings("unchecked")
                    String chHash = JsonCodec.getString((Map<String, Object>) item, "hash", "");
                    if (hash.equals(chHash)) return true;
                }
            }
        }
        return false;
    }

    public synchronized Map<String, Object> getLatestHeader() {
        return headers.get(headers.size() - 1);
    }

    public synchronized double getBalance(String address) {
        return balances.getOrDefault(address, 0.0);
    }

    public synchronized long getMsUntilNextBlock(long nowMs) {
        if (minBlockIntervalMs <= 0L) return 0L;
        if (getHeaderHeight() < 1) return 0L; // Block #1 allowed immediately after genesis.
        long lastTs = JsonCodec.getLong(getLatestHeader(), "timestamp", 0L);
        long due = lastTs + minBlockIntervalMs;
        return Math.max(0L, due - nowMs);
    }

    public synchronized int getNextNonce(String address) {
        int maxNonce = -1;
        for (Map<String, Object> block : fullChain) {
            List<Object> txs = JsonCodec.getList(block, "transactions");
            if (txs == null) continue;
            for (Object o : txs) {
                if (!(o instanceof Map)) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> tx = (Map<String, Object>) o;
                if (address.equals(JsonCodec.getString(tx, "from", null))) {
                    int n = JsonCodec.getInt(tx, "nonce", -1);
                    if (n > maxNonce) maxNonce = n;
                }
            }
        }
        for (Map<String, Object> tx : mempool.values()) {
            if (address.equals(JsonCodec.getString(tx, "from", null))) {
                int n = JsonCodec.getInt(tx, "nonce", -1);
                if (n > maxNonce) maxNonce = n;
            }
        }
        return maxNonce + 1;
    }

    public static Map<String, Object> buildSignedNameTx(Wallet wallet, String txType, String name,
                                                        String contentHash, Map<String, Object> data,
                                                        long nonce, long timestamp) {
        String normName = name.trim().toLowerCase();
        String normHash = contentHash.trim().toLowerCase();
        long baseGas = "UPDATE_NAME".equals(txType) ? BASE_GAS_UPDATE_NAME : BASE_GAS_REGISTER_NAME;

        Map<String, Object> gasPayload = JsonCodec.obj();
        gasPayload.put("type", txType);
        gasPayload.put("from", wallet.address);
        gasPayload.put("to", null);
        gasPayload.put("amount", 0L);
        gasPayload.put("name", normName);
        gasPayload.put("contentHash", normHash);
        gasPayload.put("data", data);
        gasPayload.put("nonce", nonce);
        gasPayload.put("timestamp", timestamp);
        gasPayload.put("publicKey", wallet.publicKey);
        gasPayload.put("gasPrice", DEFAULT_GAS_PRICE);

        long byteSize = JsonCodec.stableStringify(gasPayload).getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        long gas = baseGas + byteSize * DEFAULT_GAS_PER_BYTE;
        double fee = roundCoins(gas * DEFAULT_GAS_PRICE);

        Map<String, Object> tx = JsonCodec.obj();
        tx.put("type", txType);
        tx.put("from", wallet.address);
        tx.put("to", null);
        tx.put("amount", 0L);
        tx.put("name", normName);
        tx.put("contentHash", normHash);
        tx.put("data", data);
        tx.put("nonce", nonce);
        tx.put("timestamp", timestamp);
        tx.put("publicKey", wallet.publicKey);
        tx.put("byteSize", byteSize);
        tx.put("gas", gas);
        tx.put("gasPrice", DEFAULT_GAS_PRICE);
        tx.put("fee", fee);
        tx.put("signature", wallet.sign(txSigningPayload(tx)));
        tx.put("id", calculateTxId(tx));
        return tx;
    }

    public static Map<String, Object> buildSignedTransferTx(Wallet wallet, String toAddress,
                                                            double amount, String note,
                                                            long nonce, long timestamp) {
        String normTo = toAddress.trim().toLowerCase();
        double cleanAmount = roundCoins(amount);
        Object data = null;
        if (note != null && !note.trim().isEmpty()) {
            String cleanNote = note.trim();
            if (cleanNote.length() > 120) cleanNote = cleanNote.substring(0, 120);
            Map<String, Object> m = JsonCodec.obj();
            m.put("note", cleanNote);
            data = m;
        }

        Map<String, Object> gasPayload = JsonCodec.obj();
        gasPayload.put("type", "TRANSFER");
        gasPayload.put("from", wallet.address);
        gasPayload.put("to", normTo);
        gasPayload.put("amount", cleanAmount);
        gasPayload.put("name", null);
        gasPayload.put("contentHash", null);
        gasPayload.put("data", data);
        gasPayload.put("nonce", nonce);
        gasPayload.put("timestamp", timestamp);
        gasPayload.put("publicKey", wallet.publicKey);
        gasPayload.put("gasPrice", DEFAULT_GAS_PRICE);

        long byteSize = JsonCodec.stableStringify(gasPayload).getBytes(StandardCharsets.UTF_8).length;
        long gas = BASE_GAS_TRANSFER + byteSize * DEFAULT_GAS_PER_BYTE;
        double fee = roundCoins(gas * DEFAULT_GAS_PRICE);

        Map<String, Object> tx = JsonCodec.obj();
        tx.put("type", "TRANSFER");
        tx.put("from", wallet.address);
        tx.put("to", normTo);
        tx.put("amount", cleanAmount);
        tx.put("name", null);
        tx.put("contentHash", null);
        tx.put("data", data);
        tx.put("nonce", nonce);
        tx.put("timestamp", timestamp);
        tx.put("publicKey", wallet.publicKey);
        tx.put("byteSize", byteSize);
        tx.put("gas", gas);
        tx.put("gasPrice", DEFAULT_GAS_PRICE);
        tx.put("fee", fee);
        tx.put("signature", wallet.sign(txSigningPayload(tx)));
        tx.put("id", calculateTxId(tx));
        return tx;
    }

    public static boolean verifyIncomingTxBasic(Map<String, Object> tx) {
        if (tx == null) return false;
        String type = JsonCodec.getString(tx, "type", "");
        if (!"TRANSFER".equals(type) && !"REGISTER_NAME".equals(type) && !"UPDATE_NAME".equals(type)) {
            return false;
        }
        String from = JsonCodec.getString(tx, "from", null);
        String pub = JsonCodec.getString(tx, "publicKey", null);
        String sig = JsonCodec.getString(tx, "signature", null);
        String id = JsonCodec.getString(tx, "id", null);
        if (!isValidAddress(from) || !CryptoUtil.isValidPublicKey(pub) || sig == null || id == null) {
            return false;
        }
        if (!from.equals(CryptoUtil.deriveAddress(pub))) return false;
        if (!id.equals(calculateTxId(tx))) return false;
        if (!CryptoUtil.verifySignature(pub, txSigningPayload(tx), sig)) return false;
        if ("TRANSFER".equals(type)) {
            String to = JsonCodec.getString(tx, "to", null);
            double amt = JsonCodec.getDouble(tx, "amount", 0.0);
            return isValidAddress(to) && amt > 0.0;
        }
        String name = JsonCodec.getString(tx, "name", null);
        String ch = JsonCodec.getString(tx, "contentHash", null);
        return isValidVirtualName(name) && CryptoUtil.isHash64(ch);
    }

    public synchronized int getPendingCount() {
        return mempool.size();
    }

    public synchronized List<Map<String, Object>> getPendingTransactionsSummary(String localWalletAddress) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> tx : mempool.values()) {
            String from = JsonCodec.getString(tx, "from", "");
            String to = JsonCodec.getString(tx, "to", "");
            Map<String, Object> row = JsonCodec.obj();
            row.put("id", JsonCodec.getString(tx, "id", ""));
            row.put("type", JsonCodec.getString(tx, "type", ""));
            row.put("from", from);
            row.put("to", to != null ? to : "");
            row.put("name", JsonCodec.getString(tx, "name", ""));
            row.put("amount", JsonCodec.getDouble(tx, "amount", 0.0));
            row.put("fee", JsonCodec.getDouble(tx, "fee", 0.0));
            row.put("timestamp", JsonCodec.getLong(tx, "timestamp", 0L));
            row.put("isMine", localWalletAddress != null
                    && (localWalletAddress.equals(from) || localWalletAddress.equals(to)));
            row.put("status", "pending");
            out.add(row);
        }
        out.sort((a, b) -> Long.compare(JsonCodec.getLong(b, "timestamp", 0L), JsonCodec.getLong(a, "timestamp", 0L)));
        return out;
    }

    public synchronized Map<String, Object> getWalletLedger(String walletAddress) {
        List<Map<String, Object>> entries = new ArrayList<>();
        double incoming = 0.0;
        double outgoing = 0.0;
        double gasTotal = 0.0;
        long pendingCount = 0L;

        // Pending mempool entries involving this wallet first
        for (Map<String, Object> tx : mempool.values()) {
            String type = JsonCodec.getString(tx, "type", "");
            String from = JsonCodec.getString(tx, "from", "");
            String to = JsonCodec.getString(tx, "to", "");
            double amount = JsonCodec.getDouble(tx, "amount", 0.0);
            double fee = JsonCodec.getDouble(tx, "fee", 0.0);
            long ts = JsonCodec.getLong(tx, "timestamp", 0L);
            String name = JsonCodec.getString(tx, "name", "");
            boolean mineOut = walletAddress.equals(from);
            boolean mineIn = walletAddress.equals(to);
            if (!mineOut && !mineIn) continue;
            pendingCount++;

            Map<String, Object> row = JsonCodec.obj();
            row.put("id", JsonCodec.getString(tx, "id", ""));
            row.put("timestamp", ts);
            row.put("blockIndex", -1L);
            row.put("status", "En cola");
            row.put("fee", mineOut ? fee : 0.0);
            if ("TRANSFER".equals(type)) {
                if (mineOut) {
                    row.put("kind", "Enviado");
                    row.put("detail", "A " + shortHex(to));
                    row.put("delta", roundCoins(-(amount + fee)));
                } else {
                    row.put("kind", "Recibido");
                    row.put("detail", "De " + shortHex(from));
                    row.put("delta", roundCoins(amount));
                }
            } else {
                row.put("kind", "UPDATE_NAME".equals(type) ? "Actualizo" : "Registro");
                row.put("detail", name);
                row.put("delta", roundCoins(-fee));
            }
            entries.add(row);
        }

        // Confirmed transactions from newest block down
        for (int i = fullChain.size() - 1; i >= 0; i--) {
            Map<String, Object> blk = fullChain.get(i);
            long blkIdx = JsonCodec.getLong(blk, "index", i);
            List<Object> txs = JsonCodec.getList(blk, "transactions");
            if (txs == null) continue;
            for (int j = txs.size() - 1; j >= 0; j--) {
                if (!(txs.get(j) instanceof Map)) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> tx = (Map<String, Object>) txs.get(j);
                String type = JsonCodec.getString(tx, "type", "");
                String from = JsonCodec.getString(tx, "from", "");
                String to = JsonCodec.getString(tx, "to", "");
                double amount = JsonCodec.getDouble(tx, "amount", 0.0);
                double fee = JsonCodec.getDouble(tx, "fee", 0.0);
                long ts = JsonCodec.getLong(tx, "timestamp", 0L);
                String name = JsonCodec.getString(tx, "name", "");
                Map<String, Object> data = JsonCodec.getMap(tx, "data");
                String note = data != null ? JsonCodec.getString(data, "note", "") : "";

                if ("REWARD".equals(type) && walletAddress.equals(to)) {
                    incoming = roundCoins(incoming + amount);
                    Map<String, Object> row = JsonCodec.obj();
                    row.put("id", JsonCodec.getString(tx, "id", ""));
                    row.put("kind", "Minado");
                    row.put("detail", "Bloque #" + blkIdx);
                    row.put("blockIndex", blkIdx);
                    row.put("timestamp", ts);
                    row.put("status", "OK #" + blkIdx);
                    row.put("fee", 0.0);
                    row.put("delta", roundCoins(amount));
                    entries.add(row);
                } else if ("TRANSFER".equals(type)) {
                    if (walletAddress.equals(from)) {
                        outgoing = roundCoins(outgoing + amount);
                        gasTotal = roundCoins(gasTotal + fee);
                        Map<String, Object> row = JsonCodec.obj();
                        row.put("id", JsonCodec.getString(tx, "id", ""));
                        row.put("kind", "Enviado");
                        row.put("detail", "A " + shortHex(to) + (note.isEmpty() ? "" : " · " + note));
                        row.put("blockIndex", blkIdx);
                        row.put("timestamp", ts);
                        row.put("status", "OK #" + blkIdx);
                        row.put("fee", fee);
                        row.put("delta", roundCoins(-(amount + fee)));
                        entries.add(row);
                    } else if (walletAddress.equals(to)) {
                        incoming = roundCoins(incoming + amount);
                        Map<String, Object> row = JsonCodec.obj();
                        row.put("id", JsonCodec.getString(tx, "id", ""));
                        row.put("kind", "Recibido");
                        row.put("detail", "De " + shortHex(from) + (note.isEmpty() ? "" : " · " + note));
                        row.put("blockIndex", blkIdx);
                        row.put("timestamp", ts);
                        row.put("status", "OK #" + blkIdx);
                        row.put("fee", 0.0);
                        row.put("delta", roundCoins(amount));
                        entries.add(row);
                    }
                } else if (("REGISTER_NAME".equals(type) || "UPDATE_NAME".equals(type))
                        && walletAddress.equals(from)) {
                    gasTotal = roundCoins(gasTotal + fee);
                    Map<String, Object> row = JsonCodec.obj();
                    row.put("id", JsonCodec.getString(tx, "id", ""));
                    row.put("kind", "UPDATE_NAME".equals(type) ? "Actualizo" : "Registro");
                    row.put("detail", name);
                    row.put("blockIndex", blkIdx);
                    row.put("timestamp", ts);
                    row.put("status", "OK #" + blkIdx);
                    row.put("fee", fee);
                    row.put("delta", roundCoins(-fee));
                    entries.add(row);
                }
            }
        }

        Map<String, Object> result = JsonCodec.obj();
        result.put("balance", getBalance(walletAddress));
        result.put("incomingTotal", incoming);
        result.put("outgoingTotal", outgoing);
        result.put("gasTotal", gasTotal);
        result.put("pendingCount", pendingCount);
        result.put("entries", new ArrayList<Object>(entries));
        return result;
    }

    private static String shortHex(String s) {
        if (s == null || s.isEmpty()) return "-";
        return s.length() > 10 ? s.substring(0, 8) + "…" : s;
    }

    public synchronized Map<String, Object> getExportBlocksDoc() {
        Map<String, Object> doc = JsonCodec.obj();
        doc.put("networkId", networkId);
        doc.put("height", (long) getHeaderHeight());
        doc.put("fullBlocksLoaded", (long) getChainHeight());
        doc.put("difficulty", (long) difficulty);
        doc.put("blockIntervalMs", minBlockIntervalMs);
        doc.put("exportedAt", System.currentTimeMillis());
        doc.put("pendingCount", (long) mempool.size());
        doc.put("pendingTransactions", new ArrayList<Object>(mempool.values()));
        doc.put("blocks", new ArrayList<Object>(fullChain));
        return doc;
    }

    public synchronized List<Map<String, Object>> getRecentBlocksSummary(int limit) {
        return getRecentBlocksSummary(limit, null);
    }

    public synchronized List<Map<String, Object>> getBlocksPage(int offsetFromTop, int pageSize, String localWalletAddress) {
        int size = Math.max(1, Math.min(pageSize, 50));
        int startIdx = (headers.size() - 1) - Math.max(0, offsetFromTop);
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = startIdx; i >= 0 && out.size() < size; i--) {
            out.add(buildBlockSummaryRow(i, localWalletAddress));
        }
        return out;
    }

    private Map<String, Object> buildBlockSummaryRow(int i, String localWalletAddress) {
        Map<String, Object> h = headers.get(i);
        long idx = JsonCodec.getLong(h, "index", i);
        List<String> miners = new ArrayList<>();
        if (i < fullChain.size()) {
            List<Object> txs = JsonCodec.getList(fullChain.get(i), "transactions");
            if (txs != null) {
                for (Object o : txs) {
                    if (!(o instanceof Map)) continue;
                    @SuppressWarnings("unchecked")
                    Map<String, Object> tx = (Map<String, Object>) o;
                    if ("REWARD".equals(JsonCodec.getString(tx, "type", ""))) {
                        String m = JsonCodec.getString(tx, "to", null);
                        if (m != null && !miners.contains(m)) miners.add(m);
                    }
                }
            }
        }
        String minerAddr = miners.isEmpty() ? null : miners.get(0);
        boolean localIncluded = localWalletAddress != null && miners.contains(localWalletAddress);
        String minerLabel;
        if (idx == 0L) {
            minerLabel = "Genesis";
        } else if (miners.size() > 1) {
            minerLabel = localIncluded
                    ? ("Tu movil +" + (miners.size() - 1) + " activos")
                    : (miners.size() + " mineros activos");
        } else if (localIncluded) {
            minerLabel = "Tu movil";
        } else if (minerAddr != null && minerAddr.length() >= 10) {
            minerLabel = "Otro nodo (" + minerAddr.substring(0, 8) + "..)";
        } else {
            minerLabel = "Otro nodo";
        }
        Map<String, Object> row = JsonCodec.obj();
        row.put("index", idx);
        row.put("hash", JsonCodec.getString(h, "hash", ""));
        row.put("previousHash", JsonCodec.getString(h, "previousHash", ""));
        row.put("merkleRoot", JsonCodec.getString(h, "merkleRoot", ""));
        row.put("txCount", JsonCodec.getLong(h, "txCount", 0L));
        row.put("difficulty", JsonCodec.getLong(h, "difficulty", 0L));
        row.put("timestamp", JsonCodec.getLong(h, "timestamp", 0L));
        row.put("nonce", JsonCodec.getLong(h, "nonce", 0L));
        row.put("headerVersion", JsonCodec.getLong(h, "headerVersion", 1L));
        row.put("miner", minerAddr != null ? minerAddr : "");
        row.put("minerLabel", minerLabel);
        return row;
    }

    public synchronized List<Map<String, Object>> getRecentBlocksSummary(int limit, String localWalletAddress) {
        return getBlocksPage(0, Math.max(1, limit), localWalletAddress);
    }

    public synchronized boolean validateNextHeader(Map<String, Object> hdr, Map<String, Object> prev) {
        long index = JsonCodec.getLong(hdr, "index", -1L);
        long prevIndex = JsonCodec.getLong(prev, "index", -1L);
        if (index != prevIndex + 1) return false;
        String prevHash = JsonCodec.getString(hdr, "previousHash", "");
        if (!prevHash.equals(JsonCodec.getString(prev, "hash", ""))) return false;
        long diff = JsonCodec.getLong(hdr, "difficulty", -1L);
        if (diff != difficulty) return false;
        long ts = JsonCodec.getLong(hdr, "timestamp", 0L);
        long prevTs = JsonCodec.getLong(prev, "timestamp", 0L);
        if (ts + MAX_BACKWARDS_DRIFT_MS < prevTs) return false;
        String merkleRoot = JsonCodec.getString(hdr, "merkleRoot", "");
        if (!CryptoUtil.isHash64(merkleRoot)) return false;
        String claimed = JsonCodec.getString(hdr, "hash", "");
        String expected = calculateBlockHash(hdr);
        if (!claimed.equals(expected)) return false;
        return claimed.startsWith(targetPrefix((int) diff));
    }

    public synchronized boolean addHeader(Map<String, Object> raw) {
        Map<String, Object> hdr = extractHeader(raw);
        long index = JsonCodec.getLong(hdr, "index", -1L);
        if (index == 0) {
            return genesisHash.equals(JsonCodec.getString(hdr, "hash", ""));
        }
        if (index != headers.size()) return false;
        Map<String, Object> prev = headers.get(headers.size() - 1);
        if (!validateNextHeader(hdr, prev)) return false;
        headers.add(hdr);
        return true;
    }

    public synchronized boolean replaceHeaders(List<Map<String, Object>> candidate) {
        if (candidate == null || candidate.isEmpty()) return false;
        Map<String, Object> first = extractHeader(candidate.get(0));
        if (!genesisHash.equals(JsonCodec.getString(first, "hash", ""))) return false;
        List<Map<String, Object>> validated = new ArrayList<>(candidate.size());
        validated.add(first);
        for (int i = 1; i < candidate.size(); i++) {
            Map<String, Object> hdr = extractHeader(candidate.get(i));
            if (!validateNextHeader(hdr, validated.get(i - 1))) return false;
            validated.add(hdr);
        }
        if (cumulativeWork(validated).compareTo(cumulativeWork(headers)) <= 0) {
            return false;
        }
        headers.clear();
        headers.addAll(validated);
        return true;
    }

    public synchronized boolean addBlock(Map<String, Object> block) {
        long index = JsonCodec.getLong(block, "index", -1L);
        if (index != fullChain.size()) return false;
        Map<String, Object> prev = fullChain.get(fullChain.size() - 1);
        Map<String, Object> hdr = extractHeader(block);
        if (!validateNextHeader(hdr, prev)) return false;
        List<Object> txs = JsonCodec.getList(block, "transactions");
        if (txs == null) return false;
        String merkle = computeMerkleRoot(txs);
        if (!merkle.equals(JsonCodec.getString(block, "merkleRoot", ""))) return false;
        fullChain.add(block);
        if (headers.size() == index) {
            headers.add(hdr);
        } else if (headers.size() > index) {
            headers.set((int) index, hdr);
        }
        applyBlockState(block);
        for (Object txObj : txs) {
            @SuppressWarnings("unchecked")
            Map<String, Object> tx = (Map<String, Object>) txObj;
            String id = JsonCodec.getString(tx, "id", null);
            if (id != null) mempool.remove(id);
        }
        return true;
    }

    public synchronized boolean replaceChain(List<Map<String, Object>> candidate) {
        if (candidate == null || candidate.isEmpty()) return false;
        if (!genesisHash.equals(JsonCodec.getString(candidate.get(0), "hash", ""))) return false;
        for (int i = 1; i < candidate.size(); i++) {
            Map<String, Object> b = candidate.get(i);
            if (!validateNextHeader(extractHeader(b), extractHeader(candidate.get(i - 1)))) return false;
            List<Object> txs = JsonCodec.getList(b, "transactions");
            if (txs == null || !computeMerkleRoot(txs).equals(JsonCodec.getString(b, "merkleRoot", ""))) {
                return false;
            }
        }
        if (cumulativeWork(candidate).compareTo(cumulativeWork(fullChain)) <= 0) {
            return false;
        }
        fullChain.clear();
        fullChain.addAll(candidate);
        headers.clear();
        balances.clear();
        names.clear();
        previousNames.clear();
        for (Map<String, Object> b : fullChain) {
            headers.add(extractHeader(b));
            applyBlockState(b);
            List<Object> txs = JsonCodec.getList(b, "transactions");
            if (txs != null) {
                for (Object txObj : txs) {
                    if (txObj instanceof Map) {
                        @SuppressWarnings("unchecked")
                        String tid = JsonCodec.getString((Map<String, Object>) txObj, "id", null);
                        if (tid != null) mempool.remove(tid);
                    }
                }
            }
        }
        return true;
    }

    private void applyBlockState(Map<String, Object> block) {
        long blockIndex = JsonCodec.getLong(block, "index", 0L);
        List<Object> txs = JsonCodec.getList(block, "transactions");
        if (txs == null) return;
        for (Object txObj : txs) {
            @SuppressWarnings("unchecked")
            Map<String, Object> tx = (Map<String, Object>) txObj;
            String type = JsonCodec.getString(tx, "type", "");
            String to = JsonCodec.getString(tx, "to", null);
            String from = JsonCodec.getString(tx, "from", null);
            double amount = JsonCodec.getDouble(tx, "amount", 0.0);
            double fee = JsonCodec.getDouble(tx, "fee", 0.0);
            if ("REWARD".equals(type) && to != null) {
                balances.put(to, roundCoins(balances.getOrDefault(to, 0.0) + amount));
            } else if ("TRANSFER".equals(type) && from != null && to != null) {
                balances.put(from, roundCoins(balances.getOrDefault(from, 0.0) - amount - fee));
                balances.put(to, roundCoins(balances.getOrDefault(to, 0.0) + amount));
            } else if (("REGISTER_NAME".equals(type) || "UPDATE_NAME".equals(type)) && from != null) {
                balances.put(from, roundCoins(balances.getOrDefault(from, 0.0) - fee));
                String name = JsonCodec.getString(tx, "name", null);
                String contentHash = JsonCodec.getString(tx, "contentHash", null);
                if (name != null && contentHash != null && isValidVirtualName(name) && CryptoUtil.isHash64(contentHash)) {
                    Map<String, Object> rec = JsonCodec.obj();
                    rec.put("name", name.trim().toLowerCase());
                    rec.put("contentHash", contentHash.toLowerCase());
                    rec.put("owner", from);
                    rec.put("blockIndex", blockIndex);
                    rec.put("updatedAt", JsonCodec.getLong(tx, "timestamp", 0L));
                    rec.put("txId", JsonCodec.getString(tx, "id", ""));
                    Map<String, Object> data = JsonCodec.getMap(tx, "data");
                    if (data != null) {
                        rec.put("isPublic", JsonCodec.getBoolean(data, "isPublic", false));
                        String pk = JsonCodec.getString(data, "publicReadKey", null);
                        if (pk != null && CryptoUtil.isHexKey64(pk)) {
                            rec.put("publicReadKey", pk);
                        }
                        String title = JsonCodec.getString(data, "title", null);
                        if (title != null) rec.put("title", title);
                    } else {
                        rec.put("isPublic", false);
                    }
                    Map<String, Object> prevRec = names.get(name.trim().toLowerCase());
                    if (prevRec != null && !JsonCodec.getString(prevRec, "contentHash", "").equalsIgnoreCase(contentHash)) {
                        previousNames.put(name.trim().toLowerCase(), prevRec);
                    }
                    names.put(name.trim().toLowerCase(), rec);
                }
            }
        }
    }

    public static double roundCoins(double value) {
        double r = Math.round(value * 1e8) / 1e8;
        return r == 0.0 ? 0.0 : r;
    }

    public synchronized void queueTx(Map<String, Object> tx) {
        String id = JsonCodec.getString(tx, "id", null);
        if (id != null && !id.isEmpty() && mempool.size() < 500) {
            mempool.put(id, tx);
        }
    }

    public synchronized Map<String, Object> resolveName(String rawName) {
        if (rawName == null) return null;
        return names.get(rawName.trim().toLowerCase());
    }

    public synchronized List<Map<String, Object>> listPublicDomains() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> rec : names.values()) {
            if (JsonCodec.getBoolean(rec, "isPublic", false)) {
                out.add(rec);
            }
        }
        return out;
    }

    public synchronized boolean applyVerifiedNameProof(Map<String, Object> tx, int blockIndex, int txIndex,
                                                       List<Object> merkleProof) {
        if (tx == null || blockIndex < 1 || blockIndex >= headers.size()) return false;
        Map<String, Object> hdr = headers.get(blockIndex);
        String txId = JsonCodec.getString(tx, "id", null);
        if (txId == null || !txId.equals(calculateTxId(tx))) return false;
        String merkleRoot = JsonCodec.getString(hdr, "merkleRoot", "");
        if (!verifyMerkleProof(txId, merkleRoot, merkleProof, txIndex)) return false;

        String name = JsonCodec.getString(tx, "name", null);
        String contentHash = JsonCodec.getString(tx, "contentHash", null);
        if (!isValidVirtualName(name) || !CryptoUtil.isHash64(contentHash)) return false;
        String norm = name.trim().toLowerCase();
        Map<String, Object> existing = names.get(norm);
        long existingBlock = existing != null ? JsonCodec.getLong(existing, "blockIndex", -1L) : -1L;
        long existingTs = existing != null ? JsonCodec.getLong(existing, "updatedAt", -1L) : -1L;
        long incomingTs = JsonCodec.getLong(tx, "timestamp", 0L);
        if (existing != null) {
            // Anti-rollback: never replace a newer confirmed record with an older one.
            if (existingBlock > blockIndex) {
                return false;
            }
            if (existingBlock == blockIndex && existingTs > incomingTs) {
                return false;
            }
        }
        String txType = JsonCodec.getString(tx, "type", "");
        if (existing != null && "REGISTER_NAME".equals(txType)) {
            String existingOwner = JsonCodec.getString(existing, "owner", "");
            String incomingOwner = JsonCodec.getString(tx, "from", "");
            if (!existingOwner.isEmpty() && !existingOwner.equals(incomingOwner)) {
                return false;
            }
        }
        Map<String, Object> rec = JsonCodec.obj();
        rec.put("name", norm);
        rec.put("contentHash", contentHash.toLowerCase());
        rec.put("owner", JsonCodec.getString(tx, "from", ""));
        rec.put("blockIndex", (long) blockIndex);
        rec.put("updatedAt", incomingTs);
        rec.put("txId", txId);
        rec.put("verifiedAtMs", System.currentTimeMillis());
        Map<String, Object> data = JsonCodec.getMap(tx, "data");
        if (data != null) {
            rec.put("isPublic", JsonCodec.getBoolean(data, "isPublic", false));
            String pk = JsonCodec.getString(data, "publicReadKey", null);
            if (pk != null && CryptoUtil.isHexKey64(pk)) {
                rec.put("publicReadKey", pk);
            }
            String title = JsonCodec.getString(data, "title", null);
            if (title != null) rec.put("title", title);
        } else {
            rec.put("isPublic", false);
        }
        if (existing != null && !JsonCodec.getString(existing, "contentHash", "").equalsIgnoreCase(contentHash)) {
            previousNames.put(norm, existing);
        }
        names.put(norm, rec);
        return true;
    }

    public Map<String, Object> mineNextBlock(String minerAddress, AtomicBoolean shouldStop) {
        return mineNextBlock(minerAddress, null, shouldStop);
    }

    /**
     * Mines a valid headerVersion=2 PoW block containing valid mempool txs and
     * cooperative REWARD payouts split equally across ALL active full miners.
     */
    public Map<String, Object> mineNextBlock(String minerAddress, List<String> activeMiners, AtomicBoolean shouldStop) {
        long index;
        String prevHash;
        long timestamp;
        List<Object> txs = new ArrayList<>();
        synchronized (this) {
            long wait = getMsUntilNextBlock(System.currentTimeMillis());
            if (wait > 0L) return null;
            Map<String, Object> latest = fullChain.get(fullChain.size() - 1);
            index = JsonCodec.getLong(latest, "index", 0L) + 1L;
            prevHash = JsonCodec.getString(latest, "hash", ZERO_HASH);
            timestamp = Math.max(System.currentTimeMillis(), JsonCodec.getLong(latest, "timestamp", 0L));

            // Select valid pending transactions from mempool sorted by nonce & timestamp
            List<Map<String, Object>> candidates = new ArrayList<>(mempool.values());
            candidates.sort((a, b) -> {
                int c = Long.compare(JsonCodec.getLong(a, "nonce", 0L), JsonCodec.getLong(b, "nonce", 0L));
                return c != 0 ? c : Long.compare(JsonCodec.getLong(a, "timestamp", 0L), JsonCodec.getLong(b, "timestamp", 0L));
            });
            Map<String, Double> workBalances = new HashMap<>(balances);
            Map<String, String> workOwners = new HashMap<>();
            for (Map.Entry<String, Map<String, Object>> e : names.entrySet()) {
                workOwners.put(e.getKey(), JsonCodec.getString(e.getValue(), "owner", ""));
            }
            double totalFees = 0.0;
            for (Map<String, Object> tx : candidates) {
                if (!verifyIncomingTxBasic(tx)) continue;
                String type = JsonCodec.getString(tx, "type", "");
                String from = JsonCodec.getString(tx, "from", "");
                double fee = JsonCodec.getDouble(tx, "fee", 0.0);
                double amt = JsonCodec.getDouble(tx, "amount", 0.0);
                double avail = workBalances.getOrDefault(from, 0.0);
                if ("TRANSFER".equals(type)) {
                    double need = roundCoins(amt + fee);
                    if (avail + 1e-12 < need) continue;
                    String to = JsonCodec.getString(tx, "to", "");
                    workBalances.put(from, roundCoins(avail - need));
                    workBalances.put(to, roundCoins(workBalances.getOrDefault(to, 0.0) + amt));
                    totalFees = roundCoins(totalFees + fee);
                    txs.add(tx);
                } else if ("REGISTER_NAME".equals(type) || "UPDATE_NAME".equals(type)) {
                    if (avail + 1e-12 < fee) continue;
                    String normName = JsonCodec.getString(tx, "name", "").trim().toLowerCase();
                    String existingOwner = workOwners.get(normName);
                    if ("REGISTER_NAME".equals(type) && existingOwner != null) continue;
                    if ("UPDATE_NAME".equals(type) && (existingOwner == null || !existingOwner.equals(from))) continue;
                    workBalances.put(from, roundCoins(avail - fee));
                    workOwners.put(normName, from);
                    totalFees = roundCoins(totalFees + fee);
                    txs.add(tx);
                }
            }
            double totalReward = roundCoins(DEFAULT_MINING_REWARD + totalFees);
            List<String> uniqueMiners = new ArrayList<>();
            if (isValidAddress(minerAddress)) uniqueMiners.add(minerAddress.trim().toLowerCase());
            if (activeMiners != null) {
                List<String> sortedOthers = new ArrayList<>();
                for (String a : activeMiners) {
                    if (isValidAddress(a)) {
                        String norm = a.trim().toLowerCase();
                        if (!uniqueMiners.contains(norm) && !sortedOthers.contains(norm)) {
                            sortedOthers.add(norm);
                        }
                    }
                }
                Collections.sort(sortedOthers);
                for (String a : sortedOthers) {
                    if (uniqueMiners.size() >= MAX_REWARD_SPLITS) break;
                    uniqueMiners.add(a);
                }
            }
            long totalUnits = Math.round(totalReward * 1e8);
            int count = uniqueMiners.size();
            if (totalUnits > 0L && count > 0) {
                long baseUnits = totalUnits / count;
                long rem = totalUnits - baseUnits * count;
                for (int mi = 0; mi < count; mi++) {
                    long u = mi == 0 ? baseUnits + rem : baseUnits;
                    if (u > 0L) {
                        long rNonce = mi == 0 ? index : index * 1000L + mi;
                        txs.add(buildRewardTx(uniqueMiners.get(mi), roundCoins(u / 1e8), rNonce, timestamp));
                    }
                }
            }
        }

        String merkleRoot = computeMerkleRoot(txs);
        String prefix = targetPrefix(difficulty);
        Map<String, Object> block = JsonCodec.obj();
        block.put("headerVersion", 2L);
        block.put("index", index);
        block.put("timestamp", timestamp);
        block.put("transactions", txs);
        block.put("previousHash", prevHash);
        block.put("difficulty", (long) difficulty);
        block.put("merkleRoot", merkleRoot);

        currentlyHashing = true;
        currentMiningIndex = index;
        currentMiningNonce = 0L;
        currentHashRateHps = 0L;
        long startNs = System.nanoTime();
        long nonce = 0L;
        try {
            while (!shouldStop.get()) {
                block.put("nonce", nonce);
                String hash = calculateHeaderHashV2(block);
                if (hash.startsWith(prefix)) {
                    block.put("hash", hash);
                    long elapsedNs = Math.max(1L, System.nanoTime() - startNs);
                    currentHashRateHps = (long) (((nonce + 1L) * 1e9) / elapsedNs);
                    currentMiningNonce = nonce;
                    synchronized (this) {
                        if (fullChain.size() != index) {
                            return null;
                        }
                        if (!addBlock(block)) {
                            return null;
                        }
                    }
                    return block;
                }
                nonce++;
                if ((nonce & 0x3FFL) == 0L) {
                    currentMiningNonce = nonce;
                    long elapsedNs = Math.max(1L, System.nanoTime() - startNs);
                    currentHashRateHps = (long) ((nonce * 1e9) / elapsedNs);
                    if ((nonce & 0xFFFL) == 0L) {
                        try {
                            Thread.sleep(1L);
                        } catch (InterruptedException ignored) {
                            return null;
                        }
                    } else {
                        Thread.yield();
                    }
                }
            }
            return null;
        } finally {
            currentlyHashing = false;
        }
    }

    private static Map<String, Object> buildRewardTx(String minerAddress, double amount, long nonce, long timestamp) {
        Map<String, Object> tx = JsonCodec.obj();
        tx.put("type", "REWARD");
        tx.put("from", "NETWORK");
        tx.put("to", minerAddress);
        tx.put("amount", amount);
        tx.put("name", null);
        tx.put("contentHash", null);
        tx.put("data", null);
        tx.put("nonce", nonce);
        tx.put("timestamp", timestamp);
        tx.put("publicKey", null);
        tx.put("byteSize", 0L);
        tx.put("gas", 0L);
        tx.put("gasPrice", 0L);
        tx.put("fee", 0L);
        tx.put("signature", null);
        tx.put("id", calculateTxId(tx));
        return tx;
    }

    public synchronized void saveToDirectory(File dir) {
        if (dir == null) return;
        try {
            if (!dir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
            }
            Map<String, Object> hdrDoc = JsonCodec.obj();
            hdrDoc.put("networkId", networkId);
            hdrDoc.put("headers", new ArrayList<Object>(headers));
            writeAtomic(new File(dir, "headers.json"), JsonCodec.stringify(hdrDoc));

            Map<String, Object> chainDoc = JsonCodec.obj();
            chainDoc.put("networkId", networkId);
            chainDoc.put("chain", new ArrayList<Object>(fullChain));
            writeAtomic(new File(dir, "chain.json"), JsonCodec.stringify(chainDoc));

            Map<String, Object> namesDoc = JsonCodec.obj();
            namesDoc.put("names", new ArrayList<Object>(listPublicDomains()));
            writeAtomic(new File(dir, "public-names.json"), JsonCodec.stringify(namesDoc));
        } catch (Exception ignored) {
        }
    }

    @SuppressWarnings("unchecked")
    public synchronized void loadFromDirectory(File dir) {
        if (dir == null || !dir.isDirectory()) return;
        this.storageDir = dir;
        try {
            File chainFile = new File(dir, "chain.json");
            if (chainFile.isFile()) {
                String raw = new String(Files.readAllBytes(chainFile.toPath()), StandardCharsets.UTF_8);
                Map<String, Object> doc = JsonCodec.parseObject(raw);
                List<Object> list = JsonCodec.getList(doc, "chain");
                if (list != null && list.size() > 1) {
                    List<Map<String, Object>> candidate = new ArrayList<>(list.size());
                    for (Object o : list) if (o instanceof Map) candidate.add((Map<String, Object>) o);
                    replaceChain(candidate);
                }
            }
        } catch (Exception ignored) {
        }
        try {
            File hdrFile = new File(dir, "headers.json");
            if (hdrFile.isFile()) {
                String raw = new String(Files.readAllBytes(hdrFile.toPath()), StandardCharsets.UTF_8);
                Map<String, Object> doc = JsonCodec.parseObject(raw);
                List<Object> list = JsonCodec.getList(doc, "headers");
                if (list != null && list.size() > headers.size()) {
                    List<Map<String, Object>> candidate = new ArrayList<>(list.size());
                    for (Object o : list) if (o instanceof Map) candidate.add((Map<String, Object>) o);
                    replaceHeaders(candidate);
                }
            }
        } catch (Exception ignored) {
        }
        try {
            File namesFile = new File(dir, "public-names.json");
            if (namesFile.isFile()) {
                String raw = new String(Files.readAllBytes(namesFile.toPath()), StandardCharsets.UTF_8);
                Map<String, Object> doc = JsonCodec.parseObject(raw);
                List<Object> list = JsonCodec.getList(doc, "names");
                if (list != null) {
                    for (Object o : list) {
                        if (!(o instanceof Map)) continue;
                        Map<String, Object> rec = (Map<String, Object>) o;
                        String n = JsonCodec.getString(rec, "name", null);
                        if (n != null && isValidVirtualName(n) && !names.containsKey(n.toLowerCase())) {
                            names.put(n.toLowerCase(), rec);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static void writeAtomic(File target, String content) throws Exception {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        }
        try {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception fallback) {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public synchronized void setStorageDirectory(File dir) {
        this.storageDir = dir;
    }

    public synchronized void putManifest(String contentHash, Map<String, Object> manifest, boolean persistToDisk) {
        if (!CryptoUtil.isHash64(contentHash) || manifest == null) return;
        manifests.put(contentHash, manifest);
        if (persistToDisk && storageDir != null) {
            try {
                File mDir = new File(storageDir, "manifests");
                if (!mDir.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    mDir.mkdirs();
                }
                writeAtomic(new File(mDir, contentHash + ".json"), JsonCodec.stringify(manifest));
            } catch (Exception ignored) {
            }
        }
    }

    public synchronized void putManifest(String contentHash, Map<String, Object> manifest) {
        putManifest(contentHash, manifest, false);
    }

    public synchronized Map<String, Object> getManifest(String contentHash) {
        if (!CryptoUtil.isHash64(contentHash)) return null;
        Map<String, Object> mem = manifests.get(contentHash);
        if (mem != null) return mem;
        if (storageDir != null) {
            try {
                File f = new File(new File(storageDir, "manifests"), contentHash + ".json");
                if (f.isFile()) {
                    String raw = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
                    Map<String, Object> parsed = JsonCodec.parseObject(raw);
                    manifests.put(contentHash, parsed);
                    return parsed;
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    public synchronized void putChunk(String hash, byte[] bytes, boolean persistToDisk) {
        if (!CryptoUtil.isHash64(hash) || bytes == null) return;
        if (!CryptoUtil.sha256Hex(bytes).equals(hash)) {
            throw new IllegalArgumentException("Chunk SHA-256 mismatch");
        }
        long now = System.currentTimeMillis();
        evictExpiredChunks(now);
        CacheEntry prev = chunkCache.remove(hash);
        if (prev != null) chunkCacheBytes -= prev.data.length;
        if (bytes.length <= MAX_CACHE_BYTES) {
            while (chunkCacheBytes + bytes.length > MAX_CACHE_BYTES && !chunkCache.isEmpty()) {
                Map.Entry<String, CacheEntry> eldest = chunkCache.entrySet().iterator().next();
                chunkCacheBytes -= eldest.getValue().data.length;
                chunkCache.remove(eldest.getKey());
            }
            chunkCache.put(hash, new CacheEntry(bytes, now));
            chunkCacheBytes += bytes.length;
        }
        if (persistToDisk && storageDir != null && isChunkReferencedByManifest(hash)) {
            try {
                File cDir = new File(storageDir, "chunks");
                if (!cDir.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    cDir.mkdirs();
                }
                File target = new File(cDir, hash);
                File tmp = new File(cDir, hash + ".tmp");
                try (FileOutputStream out = new FileOutputStream(tmp)) {
                    out.write(bytes);
                }
                try {
                    Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (Exception fallback) {
                    Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (Exception ignored) {
            }
        }
    }

    public synchronized void putChunk(String hash, byte[] bytes) {
        putChunk(hash, bytes, false);
    }

    public synchronized byte[] getChunk(String hash) {
        if (!CryptoUtil.isHash64(hash)) return null;
        evictExpiredChunks(System.currentTimeMillis());
        CacheEntry entry = chunkCache.get(hash);
        if (entry != null) return entry.data;
        if (storageDir != null) {
            try {
                File f = new File(new File(storageDir, "chunks"), hash);
                if (f.isFile()) {
                    byte[] raw = Files.readAllBytes(f.toPath());
                    if (CryptoUtil.sha256Hex(raw).equals(hash)) {
                        putChunk(hash, raw, false);
                        return raw;
                    }
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private void evictExpiredChunks(long now) {
        List<String> expired = new ArrayList<>();
        for (Map.Entry<String, CacheEntry> e : chunkCache.entrySet()) {
            if (now - e.getValue().storedAt > CACHE_TTL_MS) {
                expired.add(e.getKey());
            }
        }
        for (String k : expired) {
            CacheEntry removed = chunkCache.remove(k);
            if (removed != null) chunkCacheBytes -= removed.data.length;
        }
    }

    public synchronized int getChunkCacheBytes() {
        return chunkCacheBytes;
    }
}
