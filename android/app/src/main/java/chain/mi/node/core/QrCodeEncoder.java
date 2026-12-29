package chain.mi.node.core;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Pure-Java ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level H = 30%),
 * Versions 1..6 (21x21 up to 41x41, max 58 bytes). Zero external dependencies.
 * High 30% error correction allows embedding a centered brand logo (~18-20% area)
 * while remaining reliably scannable by any phone camera.
 */
public final class QrCodeEncoder {
    // Version table for EC Level H (versions 1..6)
    // { totalCodewords, ecPerBlock, g1Blocks, g1DataCw, g2Blocks, g2DataCw }
    private static final int[][] VER_H = {
            null,
            {26, 17, 1, 9, 0, 0},     // V1-H (21x21): cap 7 bytes
            {44, 28, 1, 16, 0, 0},    // V2-H (25x25): cap 14 bytes
            {70, 22, 2, 13, 0, 0},    // V3-H (29x29): cap 24 bytes
            {100, 16, 4, 9, 0, 0},    // V4-H (33x33): cap 34 bytes
            {134, 22, 2, 11, 2, 12},  // V5-H (37x37): cap 44 bytes (40-hex wallet fits here!)
            {172, 28, 4, 15, 0, 0},   // V6-H (41x41): cap 58 bytes
    };

    private static final int[][] ALIGN_POS = {
            null,
            {},
            {6, 18},
            {6, 22},
            {6, 26},
            {6, 30},
            {6, 34},
    };

    private static final int[] GF_EXP = new int[512];
    private static final int[] GF_LOG = new int[256];

    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            GF_EXP[i] = x;
            GF_LOG[x] = i;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= 0x11D;
        }
        for (int i = 255; i < 512; i++) {
            GF_EXP[i] = GF_EXP[i - 255];
        }
    }

    public final int version;
    public final int size;
    public final int mask;
    public final boolean[][] modules;

    private QrCodeEncoder(int version, int size, int mask, boolean[][] modules) {
        this.version = version;
        this.size = size;
        this.mask = mask;
        this.modules = modules;
    }

    public static QrCodeEncoder encodeHighEc(String text) {
        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException("QR text cannot be empty");
        }
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        int version = -1;
        for (int v = 1; v < VER_H.length; v++) {
            int dataCw = VER_H[v][2] * VER_H[v][3] + VER_H[v][4] * VER_H[v][5];
            // Byte mode overhead: 4 mode bits + 8 count bits = 12 bits (+ up to 4 terminator bits) => 2 bytes
            if (data.length <= dataCw - 2) {
                version = v;
                break;
            }
        }
        if (version < 0) {
            throw new IllegalArgumentException("QR text too long for V1..V6 Level H (" + data.length + " bytes)");
        }

        int[] spec = VER_H[version];
        int dataCapCw = spec[2] * spec[3] + spec[4] * spec[5];
        byte[] dataCodewords = buildDataCodewords(data, dataCapCw);
        byte[] allCodewords = interleaveWithEc(dataCodewords, spec);

        int size = 17 + version * 4;
        boolean[][] isFunction = new boolean[size][size];
        boolean[][] base = new boolean[size][size];
        drawFunctionPatterns(version, size, base, isFunction);
        placeCodewords(size, allCodewords, base, isFunction);

        int bestMask = 0;
        int bestPenalty = Integer.MAX_VALUE;
        boolean[][] bestMatrix = null;
        for (int m = 0; m < 8; m++) {
            boolean[][] cand = cloneMatrix(base);
            applyMask(size, cand, isFunction, m);
            drawFormatBits(size, cand, m);
            int pen = computePenalty(size, cand);
            if (pen < bestPenalty) {
                bestPenalty = pen;
                bestMask = m;
                bestMatrix = cand;
            }
        }
        return new QrCodeEncoder(version, size, bestMask, bestMatrix);
    }

    private static byte[] buildDataCodewords(byte[] data, int dataCapCw) {
        int capBits = dataCapCw * 8;
        int[] bits = new int[capBits];
        int pos = 0;
        // Mode indicator: Byte = 0100
        pos = appendBits(bits, pos, 0b0100, 4);
        // Character count indicator (8 bits for V1..V9)
        pos = appendBits(bits, pos, data.length, 8);
        for (byte b : data) {
            pos = appendBits(bits, pos, b & 0xFF, 8);
        }
        // Terminator (up to 4 zero bits)
        int term = Math.min(4, capBits - pos);
        pos += term;
        // Pad to byte boundary
        while ((pos & 7) != 0) pos++;

        byte[] out = new byte[dataCapCw];
        int idx = 0;
        for (int i = 0; i < pos; i += 8) {
            int val = 0;
            for (int b = 0; b < 8; b++) {
                val = (val << 1) | bits[i + b];
            }
            out[idx++] = (byte) val;
        }
        int[] padBytes = {0xEC, 0x11};
        int p = 0;
        while (idx < dataCapCw) {
            out[idx++] = (byte) padBytes[p++ & 1];
        }
        return out;
    }

    private static int appendBits(int[] buf, int pos, int val, int len) {
        for (int i = len - 1; i >= 0; i--) {
            buf[pos++] = (val >>> i) & 1;
        }
        return pos;
    }

    private static byte[] interleaveWithEc(byte[] dataCw, int[] spec) {
        int totalCw = spec[0];
        int ecLen = spec[1];
        int g1Blocks = spec[2];
        int g1Len = spec[3];
        int g2Blocks = spec[4];
        int g2Len = spec[5];
        int numBlocks = g1Blocks + g2Blocks;

        byte[][] dataBlocks = new byte[numBlocks][];
        byte[][] ecBlocks = new byte[numBlocks][];
        int[] gen = rsGeneratorPoly(ecLen);

        int offset = 0;
        for (int i = 0; i < numBlocks; i++) {
            int len = i < g1Blocks ? g1Len : g2Len;
            dataBlocks[i] = Arrays.copyOfRange(dataCw, offset, offset + len);
            offset += len;
            ecBlocks[i] = rsRemainder(dataBlocks[i], gen);
        }

        byte[] result = new byte[totalCw];
        int outPos = 0;
        int maxDataLen = Math.max(g1Len, g2Len);
        for (int col = 0; col < maxDataLen; col++) {
            for (int b = 0; b < numBlocks; b++) {
                if (col < dataBlocks[b].length) {
                    result[outPos++] = dataBlocks[b][col];
                }
            }
        }
        for (int col = 0; col < ecLen; col++) {
            for (int b = 0; b < numBlocks; b++) {
                result[outPos++] = ecBlocks[b][col];
            }
        }
        return result;
    }

    public static int gfMul(int a, int b) {
        if (a == 0 || b == 0) return 0;
        return GF_EXP[GF_LOG[a] + GF_LOG[b]];
    }

    public static int[] rsGeneratorPoly(int degree) {
        int[] poly = new int[degree + 1];
        poly[0] = 1;
        for (int i = 0; i < degree; i++) {
            int root = GF_EXP[i];
            for (int j = i + 1; j >= 1; j--) {
                poly[j] = poly[j] ^ gfMul(poly[j - 1], root);
            }
        }
        return poly;
    }

    public static byte[] rsRemainder(byte[] data, int[] gen) {
        int ecLen = gen.length - 1;
        int[] rem = new int[ecLen];
        for (byte d : data) {
            int factor = (d & 0xFF) ^ rem[0];
            System.arraycopy(rem, 1, rem, 0, ecLen - 1);
            rem[ecLen - 1] = 0;
            if (factor != 0) {
                for (int i = 0; i < ecLen; i++) {
                    rem[i] ^= gfMul(gen[i + 1], factor);
                }
            }
        }
        byte[] out = new byte[ecLen];
        for (int i = 0; i < ecLen; i++) out[i] = (byte) rem[i];
        return out;
    }

    private static void drawFunctionPatterns(int version, int size, boolean[][] m, boolean[][] fn) {
        // Timing patterns
        for (int i = 0; i < size; i++) {
            setFn(m, fn, 6, i, (i & 1) == 0);
            setFn(m, fn, i, 6, (i & 1) == 0);
        }
        // Finder patterns + separators
        drawFinder(size, m, fn, 3, 3);
        drawFinder(size, m, fn, 3, size - 4);
        drawFinder(size, m, fn, size - 4, 3);

        // Alignment patterns
        int[] ap = ALIGN_POS[version];
        for (int r : ap) {
            for (int c : ap) {
                if ((r == 6 && c == 6) || (r == 6 && c == size - 7) || (r == size - 7 && c == 6)) {
                    continue;
                }
                drawAlignment(m, fn, r, c);
            }
        }

        // Reserve format info areas (filled after masking)
        for (int i = 0; i <= 8; i++) {
            if (i != 6) {
                setFn(m, fn, 8, i, false);
                setFn(m, fn, i, 8, false);
            }
        }
        for (int i = size - 8; i < size; i++) {
            setFn(m, fn, 8, i, false);
            setFn(m, fn, i, 8, false);
        }
        // Mandatory dark module
        setFn(m, fn, 4 * version + 9, 8, true);
    }

    private static void drawFinder(int size, boolean[][] m, boolean[][] fn, int cr, int cc) {
        for (int dr = -4; dr <= 4; dr++) {
            for (int dc = -4; dc <= 4; dc++) {
                int r = cr + dr;
                int c = cc + dc;
                if (r < 0 || r >= size || c < 0 || c >= size) continue;
                int d = Math.max(Math.abs(dr), Math.abs(dc));
                boolean dark = (d != 2 && d != 4);
                setFn(m, fn, r, c, dark);
            }
        }
    }

    private static void drawAlignment(boolean[][] m, boolean[][] fn, int cr, int cc) {
        for (int dr = -2; dr <= 2; dr++) {
            for (int dc = -2; dc <= 2; dc++) {
                int d = Math.max(Math.abs(dr), Math.abs(dc));
                setFn(m, fn, cr + dr, cc + dc, d != 1);
            }
        }
    }

    private static void setFn(boolean[][] m, boolean[][] fn, int r, int c, boolean dark) {
        m[r][c] = dark;
        fn[r][c] = true;
    }

    private static void placeCodewords(int size, byte[] data, boolean[][] m, boolean[][] fn) {
        int bitIdx = 0;
        int totalBits = data.length * 8;
        for (int right = size - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            boolean upward = ((right + 1) & 2) == 0;
            for (int step = 0; step < size; step++) {
                int r = upward ? (size - 1 - step) : step;
                for (int dx = 0; dx < 2; dx++) {
                    int c = right - dx;
                    if (!fn[r][c]) {
                        boolean dark = false;
                        if (bitIdx < totalBits) {
                            dark = (((data[bitIdx >>> 3] & 0xFF) >>> (7 - (bitIdx & 7))) & 1) != 0;
                            bitIdx++;
                        }
                        m[r][c] = dark;
                    }
                }
            }
        }
    }

    private static void applyMask(int size, boolean[][] m, boolean[][] fn, int mask) {
        for (int r = 0; r < size; r++) {
            for (int c = 0; c < size; c++) {
                if (fn[r][c]) continue;
                boolean invert;
                switch (mask) {
                    case 0: invert = ((r + c) % 2) == 0; break;
                    case 1: invert = (r % 2) == 0; break;
                    case 2: invert = (c % 3) == 0; break;
                    case 3: invert = ((r + c) % 3) == 0; break;
                    case 4: invert = ((r / 2 + c / 3) % 2) == 0; break;
                    case 5: invert = ((r * c) % 2 + (r * c) % 3) == 0; break;
                    case 6: invert = ((((r * c) % 2) + ((r * c) % 3)) % 2) == 0; break;
                    case 7: invert = ((((r + c) % 2) + ((r * c) % 3)) % 2) == 0; break;
                    default: invert = false; break;
                }
                if (invert) m[r][c] = !m[r][c];
            }
        }
    }

    public static int computeFormatBitsHighEc(int mask) {
        // EC Level H indicator = 0b10 (2)
        int data = (0b10 << 3) | (mask & 7);
        int rem = data;
        for (int i = 0; i < 10; i++) {
            rem = (rem << 1) ^ (((rem >>> 9) & 1) * 0x537);
        }
        return ((data << 10) | rem) ^ 0x5412;
    }

    private static void drawFormatBits(int size, boolean[][] m, int mask) {
        int bits = computeFormatBitsHighEc(mask);
        // Copy 1: around top-left finder
        for (int i = 0; i <= 5; i++) m[i][8] = getBit(bits, i);
        m[7][8] = getBit(bits, 6);
        m[8][8] = getBit(bits, 7);
        m[8][7] = getBit(bits, 8);
        for (int i = 9; i < 15; i++) m[8][14 - i] = getBit(bits, i);

        // Copy 2: top-right & bottom-left
        for (int i = 0; i < 8; i++) m[8][size - 1 - i] = getBit(bits, i);
        for (int i = 8; i < 15; i++) m[size - 15 + i][8] = getBit(bits, i);
    }

    private static boolean getBit(int val, int i) {
        return ((val >>> i) & 1) != 0;
    }

    private static int computePenalty(int size, boolean[][] m) {
        int penalty = 0;
        // Rule 1: 5+ consecutive same-color modules in rows & cols
        for (int r = 0; r < size; r++) {
            int run = 1;
            for (int c = 1; c < size; c++) {
                if (m[r][c] == m[r][c - 1]) {
                    run++;
                    if (run == 5) penalty += 3;
                    else if (run > 5) penalty += 1;
                } else {
                    run = 1;
                }
            }
        }
        for (int c = 0; c < size; c++) {
            int run = 1;
            for (int r = 1; r < size; r++) {
                if (m[r][c] == m[r - 1][c]) {
                    run++;
                    if (run == 5) penalty += 3;
                    else if (run > 5) penalty += 1;
                } else {
                    run = 1;
                }
            }
        }
        // Rule 2: 2x2 same-color blocks
        for (int r = 0; r < size - 1; r++) {
            for (int c = 0; c < size - 1; c++) {
                boolean b = m[r][c];
                if (b == m[r][c + 1] && b == m[r + 1][c] && b == m[r + 1][c + 1]) {
                    penalty += 3;
                }
            }
        }
        // Rule 4: dark ratio balance
        int dark = 0;
        for (int r = 0; r < size; r++) {
            for (int c = 0; c < size; c++) if (m[r][c]) dark++;
        }
        int total = size * size;
        int k = (Math.abs(dark * 20 - total * 10) + total - 1) / total - 1;
        penalty += Math.max(0, k) * 10;
        return penalty;
    }

    private static boolean[][] cloneMatrix(boolean[][] src) {
        boolean[][] dst = new boolean[src.length][];
        for (int i = 0; i < src.length; i++) dst[i] = src[i].clone();
        return dst;
    }
}
