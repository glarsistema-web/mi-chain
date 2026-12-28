package chain.mi.node.core;

/**
 * Pure Java IPv4 + UDP + TCP packet parser/builder with RFC 1071 checksums
 * for Android VpnService TUN packet handling (zero dependencies).
 */
public final class TunPacketCodec {
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;

    public static final class Ipv4Packet {
        public final int ihl;
        public final int totalLength;
        public final int protocol;
        public final int srcIp;
        public final int dstIp;
        public final byte[] raw;

        Ipv4Packet(int ihl, int totalLength, int protocol, int srcIp, int dstIp, byte[] raw) {
            this.ihl = ihl;
            this.totalLength = totalLength;
            this.protocol = protocol;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.raw = raw;
        }
    }

    public static final class UdpDatagram {
        public final int srcPort;
        public final int dstPort;
        public final byte[] payload;

        UdpDatagram(int srcPort, int dstPort, byte[] payload) {
            this.srcPort = srcPort;
            this.dstPort = dstPort;
            this.payload = payload;
        }
    }

    public static final class TcpSegment {
        public final int srcPort;
        public final int dstPort;
        public final long seq;
        public final long ack;
        public final int flags;
        public final int window;
        public final byte[] payload;

        TcpSegment(int srcPort, int dstPort, long seq, long ack, int flags, int window, byte[] payload) {
            this.srcPort = srcPort;
            this.dstPort = dstPort;
            this.seq = seq;
            this.ack = ack;
            this.flags = flags;
            this.window = window;
            this.payload = payload;
        }
    }

    private TunPacketCodec() {}

    public static int parseIpv4Int(String ip) {
        byte[] b = DnsCodec.parseIpv4(ip);
        return ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
    }

    public static String formatIpv4(int ip) {
        return ((ip >>> 24) & 0xFF) + "." + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "." + (ip & 0xFF);
    }

    public static Ipv4Packet parseIpv4(byte[] buf, int length) {
        if (buf == null || length < 20) return null;
        int version = (buf[0] >>> 4) & 0x0F;
        if (version != 4) return null;
        int ihl = (buf[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > length) return null;
        int totalLen = u16(buf, 2);
        if (totalLen < ihl || totalLen > length) return null;
        int proto = buf[9] & 0xFF;
        int src = i32(buf, 12);
        int dst = i32(buf, 16);
        byte[] copy = new byte[totalLen];
        System.arraycopy(buf, 0, copy, 0, totalLen);
        return new Ipv4Packet(ihl, totalLen, proto, src, dst, copy);
    }

    public static UdpDatagram parseUdp(Ipv4Packet ip) {
        if (ip.protocol != PROTO_UDP || ip.totalLength < ip.ihl + 8) return null;
        int off = ip.ihl;
        int srcPort = u16(ip.raw, off);
        int dstPort = u16(ip.raw, off + 2);
        int udpLen = u16(ip.raw, off + 4);
        if (udpLen < 8 || off + udpLen > ip.totalLength) return null;
        int payLen = udpLen - 8;
        byte[] payload = new byte[payLen];
        System.arraycopy(ip.raw, off + 8, payload, 0, payLen);
        return new UdpDatagram(srcPort, dstPort, payload);
    }

    public static TcpSegment parseTcp(Ipv4Packet ip) {
        if (ip.protocol != PROTO_TCP || ip.totalLength < ip.ihl + 20) return null;
        int off = ip.ihl;
        int srcPort = u16(ip.raw, off);
        int dstPort = u16(ip.raw, off + 2);
        long seq = u32(ip.raw, off + 4);
        long ack = u32(ip.raw, off + 8);
        int dataOff = ((ip.raw[off + 12] >>> 4) & 0x0F) * 4;
        if (dataOff < 20 || off + dataOff > ip.totalLength) return null;
        int flags = ip.raw[off + 13] & 0xFF;
        int window = u16(ip.raw, off + 14);
        int payLen = ip.totalLength - (off + dataOff);
        byte[] payload = new byte[payLen];
        System.arraycopy(ip.raw, off + dataOff, payload, 0, payLen);
        return new TcpSegment(srcPort, dstPort, seq, ack, flags, window, payload);
    }

    public static byte[] buildUdpIpv4Packet(int srcIp, int dstIp, int srcPort, int dstPort, byte[] payload) {
        int udpLen = 8 + payload.length;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];
        writeIpv4Header(pkt, totalLen, PROTO_UDP, srcIp, dstIp);
        writeU16(pkt, 20, srcPort);
        writeU16(pkt, 22, dstPort);
        writeU16(pkt, 24, udpLen);
        writeU16(pkt, 26, 0); // Checksum computed next
        System.arraycopy(payload, 0, pkt, 28, payload.length);
        int udpCsum = transportChecksum(srcIp, dstIp, PROTO_UDP, pkt, 20, udpLen);
        writeU16(pkt, 26, udpCsum == 0 ? 0xFFFF : udpCsum);
        return pkt;
    }

    public static byte[] buildTcpIpv4Packet(int srcIp, int dstIp, int srcPort, int dstPort,
                                            long seq, long ack, int flags, int window, byte[] payload) {
        int payLen = payload != null ? payload.length : 0;
        int tcpLen = 20 + payLen;
        int totalLen = 20 + tcpLen;
        byte[] pkt = new byte[totalLen];
        writeIpv4Header(pkt, totalLen, PROTO_TCP, srcIp, dstIp);
        writeU16(pkt, 20, srcPort);
        writeU16(pkt, 22, dstPort);
        writeU32(pkt, 24, seq);
        writeU32(pkt, 28, ack);
        pkt[32] = 0x50; // Data offset = 5 (20 bytes)
        pkt[33] = (byte) (flags & 0xFF);
        writeU16(pkt, 34, window);
        writeU16(pkt, 36, 0);
        writeU16(pkt, 38, 0);
        if (payLen > 0) {
            System.arraycopy(payload, 0, pkt, 40, payLen);
        }
        int tcpCsum = transportChecksum(srcIp, dstIp, PROTO_TCP, pkt, 20, tcpLen);
        writeU16(pkt, 36, tcpCsum);
        return pkt;
    }

    private static void writeIpv4Header(byte[] pkt, int totalLen, int proto, int srcIp, int dstIp) {
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[1] = 0;
        writeU16(pkt, 2, totalLen);
        writeU16(pkt, 4, 0);
        writeU16(pkt, 6, 0x4000); // Don't Fragment
        pkt[8] = 64; // TTL
        pkt[9] = (byte) proto;
        writeU16(pkt, 10, 0);
        writeU32(pkt, 12, srcIp);
        writeU32(pkt, 16, dstIp);
        writeU16(pkt, 10, rfc1071Checksum(pkt, 0, 20, 0L));
    }

    public static int rfc1071Checksum(byte[] buf, int offset, int length, long initialSum) {
        long sum = initialSum;
        int end = offset + length;
        int i = offset;
        while (i + 1 < end) {
            sum += ((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += (buf[i] & 0xFF) << 8;
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFFL) + (sum >>> 16);
        }
        return (int) (~sum & 0xFFFFL);
    }

    private static int transportChecksum(int srcIp, int dstIp, int proto, byte[] pkt, int off, int len) {
        long pseudo = ((srcIp >>> 16) & 0xFFFFL) + (srcIp & 0xFFFFL)
                + ((dstIp >>> 16) & 0xFFFFL) + (dstIp & 0xFFFFL)
                + (proto & 0xFFL) + (len & 0xFFFFL);
        return rfc1071Checksum(pkt, off, len, pseudo);
    }

    private static int u16(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
    }

    private static long u32(byte[] buf, int off) {
        return ((buf[off] & 0xFFL) << 24) | ((buf[off + 1] & 0xFFL) << 16)
                | ((buf[off + 2] & 0xFFL) << 8) | (buf[off + 3] & 0xFFL);
    }

    private static int i32(byte[] buf, int off) {
        return ((buf[off] & 0xFF) << 24) | ((buf[off + 1] & 0xFF) << 16)
                | ((buf[off + 2] & 0xFF) << 8) | (buf[off + 3] & 0xFF);
    }

    private static void writeU16(byte[] buf, int off, int v) {
        buf[off] = (byte) ((v >>> 8) & 0xFF);
        buf[off + 1] = (byte) (v & 0xFF);
    }

    private static void writeU32(byte[] buf, int off, long v) {
        buf[off] = (byte) ((v >>> 24) & 0xFF);
        buf[off + 1] = (byte) ((v >>> 16) & 0xFF);
        buf[off + 2] = (byte) ((v >>> 8) & 0xFF);
        buf[off + 3] = (byte) (v & 0xFF);
    }
}
