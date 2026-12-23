package org.qrvaultlink.mobile;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Reveal (read only) of the data that QRVaultLink desktop hides in a PNG picture ("QVP1").
 *
 * Same layout as the desktop: the least significant bit of the red, green and blue values, in
 * pixel order (alpha never used). The first 336 values carry the header (magic "QVP1", version,
 * flags, payload length, SHA-256 of the payload); the payload bits are spread over the rest of
 * the picture with a fixed step. The payload is an FSS3 container (FSS2 up to 0.3.2).
 *
 * The PNG is decoded here, in pure Java, row by row: the exact stored values are read (no colour
 * management or alpha premultiplication, which would change the hidden bits) and only one row is
 * kept in memory, so large photos do not need a large bitmap. No Android imports: testable on a
 * desktop JVM against the desktop Python code.
 */
final class PngStego {
    private PngStego() { }

    static final int HEADER_BITS = 42 * 8;                       // '>4sBBI32s'
    static final int MAX_SECRET = 2 * 1024 * 1024 + 4096;        // as the desktop
    static final long MAX_PIXELS = 40_000_000L;                  // as the desktop
    static final long MAX_FILE = 80L * 1024 * 1024;              // as the desktop

    static final String NOT_PNG = "This is not a PNG picture. Ask for the original file sent as a document. Apps convert photos "
            + "and the hidden content is lost.";
    static final String NOTHING = "No hidden content was found in this picture. If you expected it, ask for the original file sent"
            + " as a document.";
    static final String DAMAGED = "The hidden content is damaged or incomplete.";
    static final String CHANGED = "The integrity check failed. The picture may have been converted, resized or edited.";

    static final class StegoException extends Exception {
        StegoException(String m) { super(m); }
    }

    private static final byte[] SIGNATURE = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};

    /** Returns the hidden payload (an encrypted container), checked with its SHA-256. */
    static byte[] reveal(InputStream raw) throws StegoException {
        try {
            return new Reader(new DataInputStream(new LimitedStream(raw, MAX_FILE))).run();
        } catch (StegoException e) {
            throw e;
        } catch (LimitedStream.TooLarge e) {
            throw new StegoException("The picture is too large. The limit is 80 MB.");
        } catch (EOFException e) {
            throw new StegoException(DAMAGED);
        } catch (IOException e) {
            throw new StegoException("The picture could not be read. " + e.getMessage());
        } catch (OutOfMemoryError e) {
            throw new StegoException("This phone does not have enough memory for this picture.");
        }
    }

    /** Collects the hidden bits from the stream of R, G, B values. */
    private static final class Collector {
        final byte[] header = new byte[HEADER_BITS / 8];
        long c;                    // index of the next R/G/B value
        long total;                // number of R/G/B values in the picture
        int length = -1;           // payload length, known after the header
        byte[] sha;
        byte[] payload;
        long bits, got, step, next;

        /** false when everything needed has been read. */
        boolean add(int v) throws StegoException {
            if (c < HEADER_BITS) {
                if ((v & 1) != 0) header[(int) (c >> 3)] |= (byte) (0x80 >>> (c & 7));
                c++;
                if (c == HEADER_BITS) parseHeader();
                return true;
            }
            if (c == next) {
                if ((v & 1) != 0) payload[(int) (got >> 3)] |= (byte) (0x80 >>> (got & 7));
                got++;
                if (got == bits) { c++; return false; }
                next = HEADER_BITS + got * step;
            }
            c++;
            return true;
        }

        private void parseHeader() throws StegoException {
            if (header[0] != 'Q' || header[1] != 'V' || header[2] != 'P' || header[3] != '1' || header[4] != 1) {
                throw new StegoException(NOTHING);
            }
            long len = ((header[6] & 0xffL) << 24) | ((header[7] & 0xff) << 16) | ((header[8] & 0xff) << 8)
                    | (header[9] & 0xff);
            bits = len * 8;
            if (len <= 0 || len > MAX_SECRET || bits > total - HEADER_BITS) throw new StegoException(DAMAGED);
            length = (int) len;
            sha = Arrays.copyOfRange(header, 10, 42);
            payload = new byte[length];
            step = (total - HEADER_BITS) / bits;
            next = HEADER_BITS;
        }

        byte[] result() throws StegoException {
            if (c < HEADER_BITS) throw new StegoException(NOTHING);
            if (payload == null || got != bits) throw new StegoException(DAMAGED);
            try {
                byte[] h = MessageDigest.getInstance("SHA-256").digest(payload);
                if (!MessageDigest.isEqual(h, sha)) throw new StegoException(CHANGED);
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new StegoException(e.getMessage());
            }
            return payload;
        }
    }

    private static final class Reader {
        final DataInputStream in;
        int width, height, depth, colorType, channels;
        byte[] palette;            // RGB triples
        Inflater inflater = new Inflater();
        int chunkLeft;             // bytes of the current IDAT still to read
        boolean ended;
        final byte[] buf = new byte[64 * 1024];

        Reader(DataInputStream in) { this.in = in; }

        byte[] run() throws IOException, StegoException {
            byte[] sig = new byte[8];
            try {
                in.readFully(sig);
            } catch (EOFException e) {
                throw new StegoException(NOT_PNG);
            }
            if (!Arrays.equals(sig, SIGNATURE)) throw new StegoException(NOT_PNG);
            try {
                readHeaderChunks();
                return readPixels();
            } finally {
                inflater.end();
            }
        }

        /** IHDR and everything up to the first IDAT (PLTE kept). */
        private void readHeaderChunks() throws IOException, StegoException {
            boolean ihdr = false;
            while (true) {
                int len = in.readInt();
                String type = chunkType();
                if (len < 0) throw new StegoException(DAMAGED);
                if (type.equals("IHDR")) {
                    if (len != 13) throw new StegoException(DAMAGED);
                    width = in.readInt();
                    height = in.readInt();
                    depth = in.readUnsignedByte();
                    colorType = in.readUnsignedByte();
                    int compression = in.readUnsignedByte(), filter = in.readUnsignedByte(), interlace = in.readUnsignedByte();
                    in.readInt();
                    if (width <= 0 || height <= 0) throw new StegoException(DAMAGED);
                    if ((long) width * height > MAX_PIXELS) {
                        throw new StegoException("The picture is too large. The limit is 40 megapixels.");
                    }
                    // QRVaultLink writes 8-bit RGB or RGBA, not interlaced; 16-bit or interlaced pictures
                    // cannot carry its data (they were converted by another program).
                    if (compression != 0 || filter != 0 || interlace != 0) throw new StegoException(NOTHING);
                    switch (colorType) {
                        case 0: channels = 1; break;
                        case 2: channels = 3; break;
                        case 3: channels = 1; break;
                        case 4: channels = 2; break;
                        case 6: channels = 4; break;
                        default: throw new StegoException(DAMAGED);
                    }
                    if (depth == 16 || (depth != 8 && colorType != 0 && colorType != 3)) {
                        throw new StegoException(NOTHING);
                    }
                    if (depth != 1 && depth != 2 && depth != 4 && depth != 8) throw new StegoException(DAMAGED);
                    ihdr = true;
                } else if (!ihdr) {
                    throw new StegoException(DAMAGED);
                } else if (type.equals("PLTE")) {
                    if (len % 3 != 0 || len > 768) throw new StegoException(DAMAGED);
                    palette = new byte[768];
                    in.readFully(palette, 0, len);
                    in.readInt();
                } else if (type.equals("IDAT")) {
                    if (colorType == 3 && palette == null) throw new StegoException(DAMAGED);
                    chunkLeft = len;
                    return;
                } else if (type.equals("IEND")) {
                    throw new StegoException(DAMAGED);
                } else {
                    skip(len + 4L);
                }
            }
        }

        private String chunkType() throws IOException {
            byte[] t = new byte[4];
            in.readFully(t);
            return new String(t, java.nio.charset.StandardCharsets.ISO_8859_1);
        }

        private void skip(long n) throws IOException {
            while (n > 0) {
                int k = (int) Math.min(n, buf.length);
                in.readFully(buf, 0, k);
                n -= k;
            }
        }

        /** Next compressed bytes of the IDAT sequence; false at the end of the image data. */
        private boolean feed() throws IOException, StegoException {
            while (chunkLeft == 0) {
                if (ended) return false;
                in.readInt();                                  // CRC of the previous IDAT
                int len = in.readInt();
                String type = chunkType();
                if (!type.equals("IDAT")) { ended = true; return false; }
                if (len < 0) throw new StegoException(DAMAGED);
                chunkLeft = len;
            }
            int k = Math.min(chunkLeft, buf.length);
            in.readFully(buf, 0, k);
            chunkLeft -= k;
            inflater.setInput(buf, 0, k);
            return true;
        }

        private void inflateFully(byte[] row) throws IOException, StegoException {
            int off = 0;
            try {
                while (off < row.length) {
                    int n = inflater.inflate(row, off, row.length - off);
                    off += n;
                    if (n == 0) {
                        if (inflater.finished() || inflater.needsDictionary()) throw new StegoException(DAMAGED);
                        if (inflater.needsInput() && !feed()) throw new StegoException(DAMAGED);
                    }
                }
            } catch (DataFormatException e) {
                throw new StegoException(DAMAGED);
            }
        }

        private byte[] readPixels() throws IOException, StegoException {
            int bitsPerPixel = depth * channels;
            int bpp = Math.max(1, bitsPerPixel / 8);           // bytes per complete pixel, for the filters
            long rowBytesL = ((long) width * bitsPerPixel + 7) / 8;
            if (rowBytesL > Integer.MAX_VALUE - 1) throw new StegoException(DAMAGED);
            int rowBytes = (int) rowBytesL;
            byte[] line = new byte[rowBytes + 1];
            byte[] cur = new byte[rowBytes];
            byte[] prev = new byte[rowBytes];
            Collector col = new Collector();
            col.total = (long) width * height * 3;
            if (col.total < HEADER_BITS + 8) throw new StegoException(NOTHING);
            outer:
            for (int y = 0; y < height; y++) {
                inflateFully(line);
                System.arraycopy(line, 1, cur, 0, rowBytes);
                unfilter(line[0] & 0xff, cur, prev, bpp);
                for (int x = 0; x < width; x++) {
                    int r, g, b;
                    if (colorType == 2 || colorType == 6) {
                        int o = x * channels;
                        r = cur[o] & 0xff; g = cur[o + 1] & 0xff; b = cur[o + 2] & 0xff;
                    } else if (colorType == 3) {
                        int i = sample(cur, x);
                        r = palette[i * 3] & 0xff; g = palette[i * 3 + 1] & 0xff; b = palette[i * 3 + 2] & 0xff;
                    } else if (colorType == 4) {
                        r = g = b = cur[x * 2] & 0xff;
                    } else {
                        int v = sample(cur, x);
                        r = g = b = depth == 8 ? v : v * (255 / ((1 << depth) - 1));
                    }
                    if (!col.add(r) || !col.add(g) || !col.add(b)) break outer;
                }
                byte[] t = prev; prev = cur; cur = t;
            }
            return col.result();
        }

        private int sample(byte[] row, int x) {
            if (depth == 8) return row[x] & 0xff;
            int perByte = 8 / depth;
            int v = row[x / perByte] & 0xff;
            int shift = 8 - depth * (x % perByte + 1);
            return (v >> shift) & ((1 << depth) - 1);
        }

        private static void unfilter(int f, byte[] cur, byte[] prev, int bpp) throws StegoException {
            int n = cur.length;
            switch (f) {
                case 0: break;
                case 1: for (int i = bpp; i < n; i++) cur[i] += cur[i - bpp]; break;
                case 2: for (int i = 0; i < n; i++) cur[i] += prev[i]; break;
                case 3:
                    for (int i = 0; i < n; i++) {
                        int a = i >= bpp ? cur[i - bpp] & 0xff : 0;
                        cur[i] += (byte) ((a + (prev[i] & 0xff)) >>> 1);
                    }
                    break;
                case 4:
                    for (int i = 0; i < n; i++) {
                        int a = i >= bpp ? cur[i - bpp] & 0xff : 0, b = prev[i] & 0xff, c = i >= bpp ? prev[i - bpp] & 0xff : 0;
                        int p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
                        cur[i] += (byte) (pa <= pb && pa <= pc ? a : pb <= pc ? b : c);
                    }
                    break;
                default: throw new StegoException(DAMAGED);
            }
        }
    }

    /** Counts the bytes read and stops past the limit. */
    private static final class LimitedStream extends java.io.FilterInputStream {
        static final class TooLarge extends IOException { }
        private long left;
        LimitedStream(InputStream in, long max) { super(in); left = max; }
        @Override public int read() throws IOException {
            if (left <= 0) throw new TooLarge();
            int b = super.read();
            if (b >= 0) left--;
            return b;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (left <= 0) throw new TooLarge();
            int n = super.read(b, off, (int) Math.min(len, left));
            if (n > 0) left -= n;
            return n;
        }
    }
}
