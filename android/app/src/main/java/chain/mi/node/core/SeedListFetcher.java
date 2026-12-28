package chain.mi.node.core;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Fetches the rotating encrypted wss:// seed list from seeds.json.
 * Rejects plaintext ws:// URLs and verifies ECDSA signature whenever signed.
 */
public final class SeedListFetcher {
    public static final String DEFAULT_SEEDS_URL =
            "https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/seeds.json";

    public static final class SeedEntry {
        public final String wssUrl;
        public final String certSha256;

        SeedEntry(String wssUrl, String certSha256) {
            this.wssUrl = wssUrl;
            this.certSha256 = certSha256;
        }
    }

    private SeedListFetcher() {}

    public static List<SeedEntry> fetch(String seedsUrl, String expectedNetworkId) {
        List<SeedEntry> out = new ArrayList<>();
        try {
            URL url = new URL(seedsUrl != null ? seedsUrl : DEFAULT_SEEDS_URL);
            if (!"https".equalsIgnoreCase(url.getProtocol())) return out;
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(5_000);
            conn.setReadTimeout(6_000);
            conn.setRequestProperty("Accept", "application/json");
            if (conn.getResponseCode() != 200) return out;
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            try (InputStream in = conn.getInputStream()) {
                byte[] tmp = new byte[1024];
                int n;
                while ((n = in.read(tmp)) >= 0 && buf.size() < 65536) {
                    buf.write(tmp, 0, n);
                }
            }
            Map<String, Object> doc = JsonCodec.parseObject(new String(buf.toByteArray(), StandardCharsets.UTF_8));
            String net = JsonCodec.getString(doc, "networkId", "");
            if (expectedNetworkId != null && !expectedNetworkId.equals(net)) return out;

            // If signed, verify ECDSA signature before trusting entries.
            String sig = JsonCodec.getString(doc, "signature", null);
            String signerPub = JsonCodec.getString(doc, "signerPublicKey", null);
            if (sig != null || signerPub != null) {
                if (!CryptoUtil.isValidPublicKey(signerPub) || sig == null) return out;
                String signerId = JsonCodec.getString(doc, "signerNodeId", null);
                if (signerId != null && !signerId.equals(CryptoUtil.deriveNodeId(signerPub))) return out;
                Map<String, Object> signed = JsonCodec.obj();
                signed.put("version", doc.get("version"));
                signed.put("networkId", doc.get("networkId"));
                signed.put("updatedAt", doc.get("updatedAt"));
                signed.put("rotationRule", doc.get("rotationRule"));
                signed.put("seeds", doc.get("seeds"));
                if (!CryptoUtil.verifySignature(signerPub, signed, sig)) return out;
            }

            List<Object> list = JsonCodec.getList(doc, "seeds");
            if (list == null) return out;
            for (Object item : list) {
                if (!(item instanceof Map)) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> e = (Map<String, Object>) item;
                String wss = JsonCodec.getString(e, "wssUrl", "");
                String pin = JsonCodec.getString(e, "certSha256", null);
                if (wss.toLowerCase().startsWith("wss://")
                        && (pin == null || CryptoUtil.isHash64(pin))) {
                    out.add(new SeedEntry(wss.trim(), pin != null ? pin.toLowerCase() : null));
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }
}
