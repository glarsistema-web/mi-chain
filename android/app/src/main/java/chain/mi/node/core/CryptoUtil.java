package chain.mi.node.core;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cryptographic primitives matching Node.js wallet.js and storage.js:
 * - secp256k1 ECDSA with SPKI/PKCS#8 DER base64 keys and DER SHA-256 signatures
 * - SHA-256 hex hashing
 * - AES-256-GCM decryption/encryption
 *
 * Uses a direct BouncyCastleProvider instance rather than Security.getProvider("BC")
 * so Android's stripped built-in BC provider never interferes.
 */
public final class CryptoUtil {
    private static final Provider BC_PROVIDER = new BouncyCastleProvider();
    private static final SecureRandom RNG = new SecureRandom();
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final Pattern HASH64_RE = Pattern.compile("^[a-f0-9]{64}$");
    private static final Pattern HEX24_RE = Pattern.compile("^[a-fA-F0-9]{24}$");
    private static final Pattern HEX32_RE = Pattern.compile("^[a-fA-F0-9]{32}$");
    private static final Pattern HEX64_ANY_RE = Pattern.compile("^[a-fA-F0-9]{64}$");
    private static final Pattern BASE64_RE = Pattern.compile("^[A-Za-z0-9+/]+={0,2}$");

    private CryptoUtil() {}

    public static byte[] randomBytes(int length) {
        byte[] buf = new byte[length];
        RNG.nextBytes(buf);
        return buf;
    }

    public static String randomHex(int byteCount) {
        return bytesToHex(randomBytes(byteCount));
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return bytesToHex(md.digest(data));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String sha256Hex(String utf8) {
        return sha256Hex(utf8.getBytes(StandardCharsets.UTF_8));
    }

    public static String hashData(Object payload) {
        if (payload instanceof byte[]) {
            return sha256Hex((byte[]) payload);
        }
        if (payload instanceof String) {
            return sha256Hex((String) payload);
        }
        return sha256Hex(JsonCodec.stableStringify(payload));
    }

    public static String bytesToHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    public static byte[] hexToBytes(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Invalid hex string");
        }
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(hex.charAt(i), 16);
            int lo = Character.digit(hex.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static boolean isHash64(String s) {
        return s != null && HASH64_RE.matcher(s).matches();
    }

    public static boolean isHexKey64(String s) {
        return s != null && HEX64_ANY_RE.matcher(s).matches();
    }

    public static String b64Encode(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    public static byte[] b64Decode(String b64) {
        if (b64 == null) {
            throw new IllegalArgumentException("Null base64");
        }
        String compact = b64.replaceAll("\\s+", "");
        if (compact.isEmpty() || compact.length() % 4 != 0 || !BASE64_RE.matcher(compact).matches()) {
            throw new IllegalArgumentException("Malformed base64");
        }
        return Base64.getDecoder().decode(compact);
    }

    public static KeyPair generateSecp256k1KeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BC_PROVIDER);
            kpg.initialize(new ECGenParameterSpec("secp256k1"), RNG);
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate secp256k1 keypair", e);
        }
    }

    public static PublicKey parsePublicKey(String spkiBase64) {
        try {
            byte[] der = b64Decode(spkiBase64);
            KeyFactory kf = KeyFactory.getInstance("EC", BC_PROVIDER);
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(der));
            if (!(pub instanceof ECPublicKey)) {
                throw new IllegalArgumentException("Not an EC public key");
            }
            // Verify curve matches secp256k1 order.
            ECPublicKey ec = (ECPublicKey) pub;
            String orderHex = ec.getParams().getOrder().toString(16);
            if (!"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141".equalsIgnoreCase(orderHex)) {
                throw new IllegalArgumentException("Expected secp256k1 public key");
            }
            return pub;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid secp256k1 publicKey", e);
        }
    }

    public static PrivateKey parsePrivateKey(String pkcs8Base64) {
        try {
            byte[] der = b64Decode(pkcs8Base64);
            KeyFactory kf = KeyFactory.getInstance("EC", BC_PROVIDER);
            return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid secp256k1 privateKey", e);
        }
    }

    public static boolean isValidPublicKey(String spkiBase64) {
        try {
            parsePublicKey(spkiBase64);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    public static String deriveAddress(String spkiBase64) {
        PublicKey pub = parsePublicKey(spkiBase64);
        return sha256Hex(pub.getEncoded()).substring(0, 40);
    }

    public static String deriveNodeId(String spkiBase64) {
        return "node-" + deriveAddress(spkiBase64).substring(0, 16);
    }

    public static String signData(String pkcs8Base64, Object payload) {
        try {
            PrivateKey priv = parsePrivateKey(pkcs8Base64);
            byte[] msg = payloadToBytes(payload);
            Signature sig = Signature.getInstance("SHA256withECDSA", BC_PROVIDER);
            sig.initSign(priv, RNG);
            sig.update(msg);
            return b64Encode(sig.sign());
        } catch (Exception e) {
            throw new IllegalStateException("ECDSA signing failed", e);
        }
    }

    public static boolean verifySignature(String spkiBase64, Object payload, String signatureBase64) {
        try {
            if (spkiBase64 == null || signatureBase64 == null) return false;
            PublicKey pub = parsePublicKey(spkiBase64);
            byte[] sigBytes = b64Decode(signatureBase64);
            if (sigBytes.length == 0) return false;
            byte[] msg = payloadToBytes(payload);
            Signature sig = Signature.getInstance("SHA256withECDSA", BC_PROVIDER);
            sig.initVerify(pub);
            sig.update(msg);
            return sig.verify(sigBytes);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static byte[] payloadToBytes(Object payload) {
        if (payload instanceof byte[]) return (byte[]) payload;
        if (payload instanceof String) return ((String) payload).getBytes(StandardCharsets.UTF_8);
        return JsonCodec.stableStringify(payload).getBytes(StandardCharsets.UTF_8);
    }

    public static final class AesGcmResult {
        public final byte[] ciphertext;
        public final String ivHex;
        public final String authTagHex;

        AesGcmResult(byte[] ciphertext, String ivHex, String authTagHex) {
            this.ciphertext = ciphertext;
            this.ivHex = ivHex;
            this.authTagHex = authTagHex;
        }
    }

    public static AesGcmResult encryptAesGcm(byte[] plaintext, String keyHex) {
        if (plaintext == null || !isHexKey64(keyHex)) {
            throw new IllegalArgumentException("Invalid AES-256-GCM encrypt parameters");
        }
        try {
            byte[] key = hexToBytes(keyHex);
            byte[] iv = randomBytes(12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            byte[] combined = cipher.doFinal(plaintext);
            int ctLen = combined.length - 16;
            byte[] ciphertext = new byte[ctLen];
            byte[] tag = new byte[16];
            System.arraycopy(combined, 0, ciphertext, 0, ctLen);
            System.arraycopy(combined, ctLen, tag, 0, 16);
            return new AesGcmResult(ciphertext, bytesToHex(iv), bytesToHex(tag));
        } catch (Exception e) {
            throw new IllegalStateException("AES-256-GCM encryption failed", e);
        }
    }

    public static byte[] decryptAesGcm(byte[] ciphertext, String keyHex, String ivHex, String authTagHex) {
        if (ciphertext == null || !isHexKey64(keyHex) || ivHex == null || !HEX24_RE.matcher(ivHex).matches()
                || authTagHex == null || !HEX32_RE.matcher(authTagHex).matches()) {
            throw new IllegalArgumentException("Invalid AES-256-GCM parameters");
        }
        try {
            byte[] key = hexToBytes(keyHex);
            byte[] iv = hexToBytes(ivHex);
            byte[] tag = hexToBytes(authTagHex);
            byte[] combined = new byte[ciphertext.length + tag.length];
            System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
            System.arraycopy(tag, 0, combined, ciphertext.length, tag.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            return cipher.doFinal(combined);
        } catch (Exception e) {
            throw new IllegalArgumentException("AES-256-GCM decryption failed (wrong key or tampered data)", e);
        }
    }
}
