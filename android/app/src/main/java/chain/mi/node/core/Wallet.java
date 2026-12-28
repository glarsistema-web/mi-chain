package chain.mi.node.core;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.util.Map;

/**
 * ECDSA secp256k1 wallet compatible with wallet.js JSON schema.
 */
public final class Wallet {
    public final String publicKey;
    public final String privateKey;
    public final String address;
    public final String nodeId;

    private Wallet(String publicKey, String privateKey) {
        this.publicKey = publicKey;
        this.privateKey = privateKey;
        this.address = CryptoUtil.deriveAddress(publicKey);
        this.nodeId = CryptoUtil.deriveNodeId(publicKey);
    }

    public static Wallet generate() {
        KeyPair kp = CryptoUtil.generateSecp256k1KeyPair();
        return new Wallet(
                CryptoUtil.b64Encode(kp.getPublic().getEncoded()),
                CryptoUtil.b64Encode(kp.getPrivate().getEncoded())
        );
    }

    public static Wallet loadOrCreate(File file) {
        try {
            if (file.isFile()) {
                String raw = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
                Map<String, Object> json = JsonCodec.parseObject(raw);
                String pub = JsonCodec.getString(json, "publicKey", null);
                String priv = JsonCodec.getString(json, "privateKey", null);
                if (pub != null && priv != null) {
                    Wallet w = new Wallet(pub, priv);
                    String addr = JsonCodec.getString(json, "address", null);
                    if (addr == null || addr.equals(w.address)) {
                        return w;
                    }
                }
            }
        } catch (Exception ignored) {
            // Fall through to generate a fresh wallet if unreadable.
        }
        Wallet created = generate();
        created.saveToFile(file);
        return created;
    }

    public void saveToFile(File file) {
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            Map<String, Object> obj = JsonCodec.obj();
            obj.put("address", address);
            obj.put("publicKey", publicKey);
            obj.put("privateKey", privateKey);
            byte[] bytes = JsonCodec.stringify(obj).getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream out = new FileOutputStream(file)) {
                out.write(bytes);
            }
            //noinspection ResultOfMethodCallIgnored
            file.setReadable(false, false);
            //noinspection ResultOfMethodCallIgnored
            file.setReadable(true, true);
            //noinspection ResultOfMethodCallIgnored
            file.setWritable(false, false);
            //noinspection ResultOfMethodCallIgnored
            file.setWritable(true, true);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to save wallet", e);
        }
    }

    public String sign(Object payload) {
        return CryptoUtil.signData(privateKey, payload);
    }

    public boolean verify(Object payload, String signature) {
        return CryptoUtil.verifySignature(publicKey, payload, signature);
    }
}
