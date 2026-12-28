package chain.mi.node.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

/**
 * Bounds-checked, compression-loop-safe RFC 1035 DNS codec matching dns.js.
 */
public final class DnsCodec {
    public static final int TYPE_A = 1;
    public static final int TYPE_TXT = 16;
    public static final int TYPE_AAAA = 28;
    public static final int TYPE_ANY = 255;
    public static final int CLASS_IN = 1;

    public static final int RCODE_NOERROR = 0;
    public static final int RCODE_FORMERR = 1;
    public static final int RCODE_SERVFAIL = 2;
    public static final int RCODE_NXDOMAIN = 3;
    public static final int RCODE_REFUSED = 5;

    private static final int MAX_NAME_WIRE = 255;
    private static final int MAX_LABEL_LEN = 63;
    private static final int MAX_HOPS = 16;

    public static final class Query {
        public final int id;
        public final int flags;
        public final String qname;
        public final int qtype;
        public final int qclass;
        public final byte[] questionBytes;

        Query(int id, int flags, String qname, int qtype, int qclass, byte[] questionBytes) {
            this.id = id;
            this.flags = flags;
            this.qname = qname;
            this.qtype = qtype;
            this.qclass = qclass;
            this.questionBytes = questionBytes;
        }
    }

    private DnsCodec() {}

    public static Query parseQuery(byte[] pkt) {
        if (pkt == null || pkt.length < 12) return null;
        int id = u16(pkt, 0);
        int flags = u16(pkt, 2);
        if ((flags & 0x8000) != 0) return null; // Must be query (QR=0)
        int qdcount = u16(pkt, 4);
        if (qdcount < 1) return null;

        int[] nextOffset = new int[1];
        String qname = decodeName(pkt, 12, nextOffset);
        if (qname == null) return null;
        int pos = nextOffset[0];
        if (pos + 4 > pkt.length) return null;
        int qtype = u16(pkt, pos);
        int qclass = u16(pkt, pos + 2);
        int qEnd = pos + 4;
        byte[] qBytes = new byte[qEnd - 12];
        System.arraycopy(pkt, 12, qBytes, 0, qBytes.length);
        return new Query(id, flags, qname.toLowerCase(), qtype, qclass, qBytes);
    }

    public static String decodeName(byte[] pkt, int startOffset, int[] nextOffsetOut) {
        if (pkt == null || startOffset < 0 || startOffset >= pkt.length) return null;
        StringBuilder sb = new StringBuilder();
        Set<Integer> visited = new HashSet<>();
        int pos = startOffset;
        int endPos = -1;
        int hops = 0;
        int totalWire = 0;

        while (true) {
            if (pos < 0 || pos >= pkt.length) return null;
            if (!visited.add(pos)) return null; // Loop detected
            int len = pkt[pos] & 0xFF;
            if (len == 0) {
                if (endPos < 0) endPos = pos + 1;
                break;
            }
            if ((len & 0xC0) == 0xC0) {
                if (pos + 1 >= pkt.length) return null;
                if (++hops > MAX_HOPS) return null;
                int ptr = ((len & 0x3F) << 8) | (pkt[pos + 1] & 0xFF);
                if (ptr >= pkt.length) return null;
                if (endPos < 0) endPos = pos + 2;
                pos = ptr;
                continue;
            }
            if ((len & 0xC0) != 0) return null; // Reserved label bits
            if (len > MAX_LABEL_LEN || pos + 1 + len > pkt.length) return null;
            totalWire += len + 1;
            if (totalWire > MAX_NAME_WIRE) return null;
            if (sb.length() > 0) sb.append('.');
            sb.append(new String(pkt, pos + 1, len, StandardCharsets.US_ASCII));
            pos += 1 + len;
        }
        if (nextOffsetOut != null && nextOffsetOut.length > 0) {
            nextOffsetOut[0] = endPos;
        }
        return sb.toString();
    }

    public static byte[] encodeName(String domain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (domain != null && !domain.isEmpty()) {
            String trimmed = domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
            if (!trimmed.isEmpty()) {
                for (String label : trimmed.split("\\.")) {
                    byte[] raw = label.getBytes(StandardCharsets.US_ASCII);
                    if (raw.length == 0 || raw.length > MAX_LABEL_LEN) {
                        throw new IllegalArgumentException("Invalid DNS label length");
                    }
                    out.write(raw.length);
                    out.write(raw, 0, raw.length);
                }
            }
        }
        out.write(0);
        return out.toByteArray();
    }

    public static byte[] buildErrorResponse(int id, int reqFlags, byte[] questionBytes, int rcode) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeU16(out, id);
        int rd = reqFlags & 0x0100;
        int respFlags = 0x8000 | 0x0400 | rd | (rcode & 0x0F); // QR=1, AA=1
        writeU16(out, respFlags);
        writeU16(out, questionBytes != null ? 1 : 0);
        writeU16(out, 0);
        writeU16(out, 0);
        writeU16(out, 0);
        if (questionBytes != null) {
            out.write(questionBytes, 0, questionBytes.length);
        }
        return out.toByteArray();
    }

    public static byte[] buildAResponse(Query q, String ipv4, int ttlSec) {
        byte[] ip = parseIpv4(ipv4);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeHeader(out, q, 1);
        out.write(q.questionBytes, 0, q.questionBytes.length);
        // Compression pointer to question name at offset 12.
        writeU16(out, 0xC00C);
        writeU16(out, TYPE_A);
        writeU16(out, CLASS_IN);
        writeU32(out, ttlSec);
        writeU16(out, 4);
        out.write(ip, 0, 4);
        return out.toByteArray();
    }

    public static byte[] buildTxtResponse(Query q, String txt, int ttlSec) {
        byte[] raw = txt.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream rdata = new ByteArrayOutputStream();
        int offset = 0;
        if (raw.length == 0) {
            rdata.write(0);
        } else {
            while (offset < raw.length) {
                int chunk = Math.min(255, raw.length - offset);
                rdata.write(chunk);
                rdata.write(raw, offset, chunk);
                offset += chunk;
            }
        }
        byte[] rbytes = rdata.toByteArray();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeHeader(out, q, 1);
        out.write(q.questionBytes, 0, q.questionBytes.length);
        writeU16(out, 0xC00C);
        writeU16(out, TYPE_TXT);
        writeU16(out, CLASS_IN);
        writeU32(out, ttlSec);
        writeU16(out, rbytes.length);
        out.write(rbytes, 0, rbytes.length);
        return out.toByteArray();
    }

    public static byte[] buildNoDataResponse(Query q) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeHeader(out, q, 0);
        out.write(q.questionBytes, 0, q.questionBytes.length);
        return out.toByteArray();
    }

    private static void writeHeader(ByteArrayOutputStream out, Query q, int ancount) {
        writeU16(out, q.id);
        int rd = q.flags & 0x0100;
        writeU16(out, 0x8000 | 0x0400 | rd); // QR=1, AA=1, NOERROR
        writeU16(out, 1);
        writeU16(out, ancount);
        writeU16(out, 0);
        writeU16(out, 0);
    }

    public static byte[] parseIpv4(String ipv4) {
        String[] parts = ipv4.split("\\.");
        if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4: " + ipv4);
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            int v = Integer.parseInt(parts[i]);
            if (v < 0 || v > 255) throw new IllegalArgumentException("Invalid IPv4 octet: " + v);
            out[i] = (byte) v;
        }
        return out;
    }

    private static int u16(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeU32(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }
}
