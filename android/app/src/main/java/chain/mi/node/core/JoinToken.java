package chain.mi.node.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Parses chain:// join tokens emitted by index.js /connect-info as well as raw ws:// / wss:// URLs.
 */
public final class JoinToken {
    public final List<String> peers;
    public final String networkId;
    public final String relayNodeId;

    private JoinToken(List<String> peers, String networkId, String relayNodeId) {
        this.peers = peers;
        this.networkId = networkId;
        this.relayNodeId = relayNodeId;
    }

    public static JoinToken parse(String input) {
        List<String> peers = new ArrayList<>();
        if (input == null || input.trim().isEmpty()) {
            return new JoinToken(peers, null, null);
        }
        String trimmed = input.trim();
        if (trimmed.toLowerCase().startsWith("chain://")) {
            if (trimmed.length() > 4096) {
                throw new IllegalArgumentException("Join token too long");
            }
            String b64 = trimmed.substring("chain://".length()).trim();
            int slash = b64.indexOf('/');
            if (slash >= 0) b64 = b64.substring(0, slash);
            byte[] decoded = Base64.getUrlDecoder().decode(b64);
            Map<String, Object> obj = JsonCodec.parseObject(new String(decoded, StandardCharsets.UTF_8));
            String ep = JsonCodec.getString(obj, "endpoint", null);
            if (ep != null && !ep.isEmpty()) peers.add(ep);
            List<Object> list = JsonCodec.getList(obj, "peers");
            if (list != null) {
                for (Object item : list) {
                    if (item instanceof String && !((String) item).isEmpty() && !peers.contains(item)) {
                        peers.add((String) item);
                    }
                }
            }
            String netId = JsonCodec.getString(obj, "networkId", null);
            String relayId = JsonCodec.getString(obj, "relayNodeId", null);
            return new JoinToken(peers, netId, relayId);
        }

        for (String part : trimmed.split(",")) {
            String p = part.trim();
            if (!p.isEmpty() && !peers.contains(p)) {
                peers.add(p);
            }
        }
        return new JoinToken(peers, null, null);
    }
}
