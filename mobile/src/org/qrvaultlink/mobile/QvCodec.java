package org.qrvaultlink.mobile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;

/**
 * QRVaultLink QR formats, byte-for-byte the same as QRVaultLink desktop.
 * Pure Java (no Android imports) so it can be tested on a desktop JVM against the
 * desktop Python code.
 *
 * Readable QR: plain text, no header. A QRVaultLink part / frame is one JSON header line,
 * a newline, then the data in Base45 (RFC 9285):
 *   part   {"q":2,"id","i","t","a","h","e":"b45"[,"k","n","c"]}   (a set of t parts; the
 *          phone creates only t = 1, but reads sets made by the desktop)
 *   frame  {"q":2,"f":1,"id","i":seq,"t":K,"L":length,"a","h","e":"b45"[,"k","n","c"]}
 *          (animated QR: fountain code over K pieces)
 * a = N (not encrypted) / A (FSS3 password; FSS2 up to 0.3.2) / R (FSS2 public key, up to 0.3.2:
 * recognised only); h = first 16 hex digits
 * of SHA-256 of the whole data; k, n, c (text or file, name, gzip) only when a = N.
 */
final class QvCodec {
    private QvCodec() { }

    static final int SINGLE_CHUNK = 900;          // data bytes in one "webcam" QR (desktop profile)
    static final int SINGLE_READABLE = 900;       // plain readable text in one QR
    static final int ANIM_BLOCK = 600;            // data bytes per animated frame (desktop profile)
    static final int MAX_PARTS = 120;
    static final int MAX_CHUNK_CHARS = 4400;
    static final int MAX_BLOB = 300 * 1024;
    static final int MAX_UNPACKED = 256 * 1024;
    static final int MAX_FOUNTAIN_BLOCKS = 400;
    static final int MAX_FOUNTAIN_SEQ = 10_000_000;
    static final double FOUNTAIN_OVERHEAD = 1.05;
    static final int VIDEO_FPS = 5;
    private static final SecureRandom RNG = new SecureRandom();

    static final class QvException extends Exception {
        QvException(String m) { super(m); }
    }

    // ------------------------------------------------------------------ Base45

    static final String B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

    static String b45encode(byte[] data) {
        StringBuilder out = new StringBuilder(data.length * 3 / 2 + 2);
        int i = 0;
        for (; i + 1 < data.length; i += 2) {
            int n = (data[i] & 0xff) * 256 + (data[i + 1] & 0xff);
            out.append(B45.charAt(n % 45)).append(B45.charAt(n / 45 % 45)).append(B45.charAt(n / 2025));
        }
        if (i < data.length) {
            int n = data[i] & 0xff;
            out.append(B45.charAt(n % 45)).append(B45.charAt(n / 45));
        }
        return out.toString();
    }

    static byte[] b45decode(String text) throws QvException {
        int len = text.length();
        if (len % 3 == 1) throw new QvException("The content is damaged.");
        ByteArrayOutputStream out = new ByteArrayOutputStream(len * 2 / 3 + 1);
        for (int i = 0; i < len; i += 3) {
            int a = val(text.charAt(i)), b = val(text.charAt(i + 1));
            if (i + 2 < len) {
                int n = a + b * 45 + val(text.charAt(i + 2)) * 2025;
                if (n > 0xFFFF) throw new QvException("The content is damaged.");
                out.write(n >> 8);
                out.write(n & 0xff);
            } else {
                int n = a + b * 45;
                if (n > 0xFF) throw new QvException("The content is damaged.");
                out.write(n);
            }
        }
        return out.toByteArray();
    }

    private static int val(char c) throws QvException {
        int v = B45.indexOf(c);
        if (v < 0) throw new QvException("The content is damaged.");
        return v;
    }

    static boolean isAlphanumeric(String s) {
        for (int i = 0; i < s.length(); i++) if (B45.indexOf(s.charAt(i)) < 0) return false;
        return true;
    }

    // ------------------------------------------------------------- tiny JSON

    /** Same output as Python json.dumps(..., separators=(',', ':'), ensure_ascii=False). */
    static String json(Map<String, Object> m) {
        StringBuilder b = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (!first) b.append(',');
            first = false;
            quote(b, e.getKey());
            b.append(':');
            Object v = e.getValue();
            if (v instanceof String) quote(b, (String) v);
            else b.append(v);
        }
        return b.append('}').toString();
    }

    private static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    /** Parses a flat JSON object of strings, integers, booleans and null. Null if invalid. */
    static Map<String, Object> parseObject(String s) {
        try {
            int[] p = {0};
            skip(s, p);
            if (s.charAt(p[0]) != '{') return null;
            p[0]++;
            Map<String, Object> m = new HashMap<>();
            skip(s, p);
            if (s.charAt(p[0]) == '}') return m;
            while (true) {
                skip(s, p);
                String k = str(s, p);
                skip(s, p);
                if (s.charAt(p[0]++) != ':') return null;
                skip(s, p);
                char c = s.charAt(p[0]);
                Object v;
                if (c == '"') v = str(s, p);
                else if (c == '-' || (c >= '0' && c <= '9')) {
                    int st = p[0]++;
                    while (p[0] < s.length() && "0123456789.eE+-".indexOf(s.charAt(p[0])) >= 0) p[0]++;
                    String num = s.substring(st, p[0]);
                    if (num.indexOf('.') >= 0 || num.indexOf('e') >= 0 || num.indexOf('E') >= 0) v = Double.parseDouble(num);
                    else v = Long.parseLong(num);
                } else if (s.startsWith("true", p[0])) { v = Boolean.TRUE; p[0] += 4; }
                else if (s.startsWith("false", p[0])) { v = Boolean.FALSE; p[0] += 5; }
                else if (s.startsWith("null", p[0])) { v = null; p[0] += 4; }
                else return null;                  // nested values are never used
                m.put(k, v);
                skip(s, p);
                char d = s.charAt(p[0]++);
                if (d == '}') { skip(s, p); return p[0] == s.length() ? m : null; }
                if (d != ',') return null;
            }
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void skip(String s, int[] p) {
        while (p[0] < s.length() && " \t\r\n".indexOf(s.charAt(p[0])) >= 0) p[0]++;
    }

    private static String str(String s, int[] p) {
        if (s.charAt(p[0]) != '"') throw new IllegalArgumentException();
        p[0]++;
        StringBuilder b = new StringBuilder();
        while (true) {
            char c = s.charAt(p[0]++);
            if (c == '"') return b.toString();
            if (c != '\\') { b.append(c); continue; }
            char e = s.charAt(p[0]++);
            switch (e) {
                case '"': b.append('"'); break;
                case '\\': b.append('\\'); break;
                case '/': b.append('/'); break;
                case 'n': b.append('\n'); break;
                case 'r': b.append('\r'); break;
                case 't': b.append('\t'); break;
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'u': b.append((char) Integer.parseInt(s.substring(p[0], p[0] + 4), 16)); p[0] += 4; break;
                default: throw new IllegalArgumentException();
            }
        }
    }

    // ------------------------------------------------------------- helpers

    static String sha16(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 8; i++) b.append(String.format("%02x", d[i] & 0xff));
            return b.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String newSetId() {
        byte[] r = new byte[4];
        RNG.nextBytes(r);
        StringBuilder b = new StringBuilder();
        for (byte x : r) b.append(String.format("%02x", x & 0xff));
        return b.toString();
    }

    static byte[] gunzipLimited(byte[] data) throws QvException {
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(data))) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > MAX_UNPACKED) {
                    throw new QvException("The content exceeds the limit of 256 KB when decompressed.");
                }
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new QvException("The content is damaged.");
        }
    }

    static byte[] gzip(byte[] data) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(bo);
            gz.write(data);
            gz.close();
            byte[] out = bo.toByteArray();
            // mtime = 0 and no OS byte, like the desktop (not needed for reading, only tidiness)
            out[4] = out[5] = out[6] = out[7] = 0;
            return out;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------- content

    /** What a QR carries before it is drawn: alg N/A/R, kind "t"/"f" (N only), name, data. */
    static final class Content {
        final String alg;          // "N", "A" or "R"
        final byte[] blob;         // FSS2 container (A/R) or data, maybe gzipped (N)
        final String kind;         // "t" or "f" (N only)
        final String name;         // file name (N file only)
        final boolean compressed;
        Content(String alg, byte[] blob, String kind, String name, boolean compressed) {
            this.alg = alg; this.blob = blob; this.kind = kind; this.name = name; this.compressed = compressed;
        }
    }

    /** Not encrypted: compressed when that helps, exactly as the desktop. */
    static Content plainContent(boolean isFile, String name, byte[] data) {
        byte[] packed = gzip(data);
        boolean c = packed.length < data.length;
        return new Content("N", c ? packed : data, isFile ? "f" : "t", isFile ? name : "", c);
    }

    static Content encryptedContent(String alg, byte[] fss2) {
        return new Content(alg, fss2, "", "", false);
    }

    private static LinkedHashMap<String, Object> baseHeader(Content c, String id) {
        LinkedHashMap<String, Object> h = new LinkedHashMap<>();
        h.put("q", 2);
        h.put("id", id);
        return h;
    }

    private static void tail(LinkedHashMap<String, Object> h, Content c) {
        h.put("a", c.alg);
        h.put("h", sha16(c.blob));
        h.put("e", "b45");
        if ("N".equals(c.alg)) {
            h.put("k", c.kind);
            h.put("n", c.name);
            h.put("c", c.compressed ? 1 : 0);
        }
    }

    /** One QR holding everything (a set of 1 part), or null if it does not fit. */
    static String singlePart(Content c) {
        if (c.blob.length > SINGLE_CHUNK) return null;
        LinkedHashMap<String, Object> h = baseHeader(c, newSetId());
        h.put("i", 1);
        h.put("t", 1);
        tail(h, c);
        return json(h) + "\n" + b45encode(c.blob);
    }

    // ------------------------------------------------------------- fountain

    /** Which pieces frame `seq` combines: same as the desktop (SHAKE-128 of "QVF|id|seq"). */
    static BitSet fountainMask(String setId, long seq, int k) {
        BitSet m = new BitSet(k);
        if (seq < k) {
            m.set((int) seq);
            return m;
        }
        byte[] d = Shake128.digest(("QVF|" + setId + "|" + seq).getBytes(StandardCharsets.US_ASCII), (k + 7) / 8);
        // Python: int.from_bytes(digest, 'big') & ((1 << k) - 1): bit b counts from the right
        for (int b = 0; b < k; b++) {
            int byteIndex = d.length - 1 - b / 8;
            if (((d[byteIndex] >> (b % 8)) & 1) != 0) m.set(b);
        }
        if (m.isEmpty()) m.set((int) (seq % k));
        return m;
    }

    static int framesNeeded(int k) { return (int) (k * FOUNTAIN_OVERHEAD) + 2; }
    static int videoFrames(int k) { return (int) (k * 1.6) + 5; }

    /** Endless animated-QR frames for one content (same frames as the desktop would make). */
    static final class FountainEncoder {
        final Content content;
        final String setId;
        final int block;
        final int k;
        private final byte[][] pieces;
        private final String hash;

        FountainEncoder(Content c, String setId, int block) throws QvException {
            this.content = c;
            this.setId = setId;
            this.block = block;
            this.k = Math.max(1, (c.blob.length + block - 1) / block);
            if (k > MAX_FOUNTAIN_BLOCKS) throw new QvException("The content is too large for an animated QR.");
            pieces = new byte[k][block];
            for (int i = 0; i < k; i++) {
                int from = i * block, n = Math.min(block, c.blob.length - from);
                if (n > 0) System.arraycopy(c.blob, from, pieces[i], 0, n);
            }
            hash = sha16(c.blob);
        }

        FountainEncoder(Content c) throws QvException { this(c, newSetId(), ANIM_BLOCK); }

        String frame(long seq) {
            BitSet m = fountainMask(setId, seq, k);
            byte[] data = new byte[block];
            for (int b = m.nextSetBit(0); b >= 0; b = m.nextSetBit(b + 1)) {
                byte[] p = pieces[b];
                for (int i = 0; i < block; i++) data[i] ^= p[i];
            }
            LinkedHashMap<String, Object> h = new LinkedHashMap<>();
            h.put("q", 2);
            h.put("f", 1);
            h.put("id", setId);
            h.put("i", seq);
            h.put("t", k);
            h.put("L", content.blob.length);
            h.put("a", content.alg);
            h.put("h", hash);
            h.put("e", "b45");
            if ("N".equals(content.alg)) {
                h.put("k", content.kind);
                h.put("n", content.name);
                h.put("c", content.compressed ? 1 : 0);
            }
            return json(h) + "\n" + b45encode(data);
        }
    }

    // ------------------------------------------------------------- reading

    /** A complete item: readable text, a plain text or file, or an encrypted FSS2 container. */
    static final class Item {
        final String alg;          // N / A / R
        final String kind;         // "text", "file" or "encrypted"
        final String name;
        final byte[] data;
        final boolean readable;
        Item(String alg, String kind, String name, byte[] data, boolean readable) {
            this.alg = alg; this.kind = kind; this.name = name; this.data = data; this.readable = readable;
        }
    }

    /** Result of adding one decoded QR text. */
    static final class Event {
        static final int PART = 1, COMPLETE = 2, TEXT = 3, DUPLICATE = 4, INVALID = 5;
        final int type;
        final Item item;            // COMPLETE / TEXT
        final int have, total;      // progress (pieces or parts)
        final boolean fountain;
        final List<Integer> missing;
        final String reason;
        Event(int type, Item item, int have, int total, boolean fountain, List<Integer> missing, String reason) {
            this.type = type; this.item = item; this.have = have; this.total = total;
            this.fountain = fountain; this.missing = missing; this.reason = reason;
        }
        static Event invalid(String r) { return new Event(INVALID, null, 0, 0, false, null, r); }
    }

    private static final class Group {
        Map<String, Object> meta;
        int total;
        long at;                    // time of the last new part
        final TreeMap<Integer, String> parts = new TreeMap<>();
    }

    private static final class Fountain {
        Map<String, Object> meta;
        int k, length, block;
        long at;                    // time of the last new frame
        final HashMap<Integer, Object[]> pivots = new HashMap<>();   // top bit -> {BitSet, byte[]}
        final Set<Long> seen = new HashSet<>();
    }

    /** Collects QR texts (camera frames, pictures) and rebuilds complete items. */
    static final class Assembler {
        private final Map<String, Group> groups = new HashMap<>();
        private final Map<String, Fountain> fountains = new HashMap<>();
        private final Map<String, Item> done = new HashMap<>();        // sets already read in full
        private final Map<String, Item> plainSeen = new HashMap<>();
        final List<Item> items = new ArrayList<>();
        private final java.util.function.LongSupplier clock;

        Assembler() { this(() -> System.nanoTime() / 1_000_000L); }

        /** clock: milliseconds, also counted while the phone sleeps. */
        Assembler(java.util.function.LongSupplier clock) { this.clock = clock; }

        Event add(String payload) {
            int nl = payload.indexOf('\n');
            Map<String, Object> meta = null;
            String body = null;
            if (payload.startsWith("{") && nl > 0) {
                meta = parseObject(payload.substring(0, nl));
                body = payload.substring(nl + 1);
                while (!body.isEmpty() && "\r\n\u0000".indexOf(body.charAt(body.length() - 1)) >= 0) {
                    body = body.substring(0, body.length() - 1);
                }
                if (meta != null && !(meta.get("id") != null && meta.get("i") instanceof Long && meta.get("t") instanceof Long)) {
                    meta = null;
                }
            }
            if (meta == null) {
                String text = payload.replace("\u0000", "");
                if (text.trim().isEmpty()) return Event.invalid("This QR code is empty.");
                Item it = plainSeen.get(text);          // read again: the same content is shown again
                if (it == null) {
                    it = new Item("N", "text", "", text.getBytes(StandardCharsets.UTF_8), true);
                    plainSeen.put(text, it);
                    items.add(it);
                }
                return new Event(Event.TEXT, it, 1, 1, false, null, null);
            }
            if (!Long.valueOf(2).equals(meta.get("q"))) {
                return Event.invalid("This is a QR code of QRVaultLink 1.0. Open it with QRVaultLink on a computer.");
            }
            String id = String.valueOf(meta.get("id"));
            if (id.length() > 64) id = id.substring(0, 64);
            if (Long.valueOf(1).equals(meta.get("f"))) return addFountain(id, meta, body);
            return addPart(id, meta, body);
        }

        private Event addPart(String id, Map<String, Object> meta, String body) {
            long i = (Long) meta.get("i"), t = (Long) meta.get("t");
            if (t < 1 || t > MAX_PARTS || i < 1 || i > t || body.length() > MAX_CHUNK_CHARS) {
                return Event.invalid("This QR code has invalid numbers.");
            }
            Item before = done.get(id);
            if (before != null) return new Event(Event.COMPLETE, before, (int) t, (int) t, false, new ArrayList<>(), null);
            Group g = groups.get(id);
            if (g == null) {
                g = new Group();
                g.meta = meta;
                g.total = (int) t;
                groups.put(id, g);
            }
            if (g.total != t) return Event.invalid("This part belongs to a different set.");
            if (g.parts.containsKey((int) i)) return progress(Event.DUPLICATE, g);
            g.parts.put((int) i, body);
            g.at = clock.getAsLong();
            if (g.parts.size() < g.total) return progress(Event.PART, g);
            groups.remove(id);
            try {
                byte[] blob;
                if ("b45".equals(g.meta.get("e"))) {
                    ByteArrayOutputStream o = new ByteArrayOutputStream();
                    for (String p : g.parts.values()) {
                        byte[] d = b45decode(p);
                        o.write(d, 0, d.length);
                        if (o.size() > MAX_BLOB) throw new QvException("The content is too large.");
                    }
                    blob = o.toByteArray();
                } else {
                    StringBuilder all = new StringBuilder();
                    for (String p : g.parts.values()) all.append(p);
                    try {
                        blob = java.util.Base64.getDecoder().decode(all.toString());
                    } catch (IllegalArgumentException e) {
                        throw new QvException("The content is damaged.");
                    }
                    if (blob.length > MAX_BLOB) throw new QvException("The content is too large.");
                }
                Item it = finish(g.meta, blob);
                done.put(id, it);
                items.add(it);
                return new Event(Event.COMPLETE, it, g.total, g.total, false, new ArrayList<>(), null);
            } catch (QvException e) {
                return Event.invalid(e.getMessage());
            }
        }

        private static Event progress(int type, Group g) {
            List<Integer> missing = new ArrayList<>();
            for (int n = 1; n <= g.total; n++) if (!g.parts.containsKey(n)) missing.add(n);
            return new Event(type, null, g.parts.size(), g.total, false, missing, null);
        }

        private Event addFountain(String id, Map<String, Object> meta, String body) {
            long seq = (Long) meta.get("i"), k = (Long) meta.get("t");
            long length = meta.get("L") instanceof Long ? (Long) meta.get("L") : -1;
            if (k < 1 || k > MAX_FOUNTAIN_BLOCKS || seq < 0 || seq > MAX_FOUNTAIN_SEQ || length <= 0
                    || length > MAX_BLOB || body.length() > MAX_CHUNK_CHARS || !"b45".equals(meta.get("e"))) {
                return Event.invalid("This frame of the animated QR is not valid.");
            }
            Item before = done.get(id);
            if (before != null) return new Event(Event.COMPLETE, before, (int) k, (int) k, true, null, null);
            byte[] data;
            try {
                data = b45decode(body);
            } catch (QvException e) {
                return Event.invalid(e.getMessage());
            }
            Fountain f = fountains.get(id);
            if (f == null) {
                int block = data.length;
                if (block <= 0 || block > 3000 || (length + block - 1) / block != k) {
                    return Event.invalid("This frame of the animated QR is not valid.");
                }
                f = new Fountain();
                f.meta = meta;
                f.k = (int) k;
                f.length = (int) length;
                f.block = block;
                fountains.put(id, f);
            }
            if (k != f.k || length != f.length || data.length != f.block
                    || !String.valueOf(meta.get("h")).equals(String.valueOf(f.meta.get("h")))
                    || !String.valueOf(meta.get("a")).equals(String.valueOf(f.meta.get("a")))) {
                return Event.invalid("This frame belongs to a different animated QR.");
            }
            if (!f.seen.add(seq)) return new Event(Event.DUPLICATE, null, f.pivots.size(), f.k, true, null, null);
            f.at = clock.getAsLong();
            BitSet mask = fountainMask(id, seq, f.k);
            byte[] row = data.clone();
            while (!mask.isEmpty()) {
                int top = mask.length() - 1;
                Object[] pv = f.pivots.get(top);
                if (pv == null) {
                    f.pivots.put(top, new Object[]{mask, row});
                    break;
                }
                mask.xor((BitSet) pv[0]);
                byte[] pr = (byte[]) pv[1];
                for (int i = 0; i < row.length; i++) row[i] ^= pr[i];
            }
            if (f.pivots.size() < f.k) return new Event(Event.PART, null, f.pivots.size(), f.k, true, null, null);
            byte[][] solved = new byte[f.k][];
            for (int top = 0; top < f.k; top++) {        // every row's other bits are lower pieces
                Object[] pv = f.pivots.get(top);
                BitSet m = (BitSet) ((BitSet) pv[0]).clone();
                m.clear(top);
                byte[] v = ((byte[]) pv[1]).clone();
                for (int b = m.nextSetBit(0); b >= 0; b = m.nextSetBit(b + 1)) {
                    byte[] s = solved[b];
                    for (int i = 0; i < v.length; i++) v[i] ^= s[i];
                }
                solved[top] = v;
            }
            byte[] blob = new byte[f.length];
            for (int b = 0; b < f.k; b++) {
                int from = b * f.block, n = Math.min(f.block, f.length - from);
                if (n > 0) System.arraycopy(solved[b], 0, blob, from, n);
            }
            fountains.remove(id);
            try {
                Item it = finish(f.meta, blob);
                done.put(id, it);
                items.add(it);
                return new Event(Event.COMPLETE, it, f.k, f.k, true, null, null);
            } catch (QvException e) {
                return Event.invalid(e.getMessage());
            }
        }

        /** Progress of the set being read (the first incomplete one), or null. */
        Event pending() {
            for (Fountain f : fountains.values()) return new Event(Event.PART, null, f.pivots.size(), f.k, true, null, null);
            for (Group g : groups.values()) return progress(Event.PART, g);
            return null;
        }

        /** Clear on a content: it is wiped and its QR codes can be read again from the start. */
        void forget(Item it) {
            done.values().removeIf(x -> x == it);
            plainSeen.values().removeIf(x -> x == it);
            items.remove(it);
            Arrays.fill(it.data, (byte) 0);
        }

        /**
         * App lock: only encrypted sets still being read stay, for keepMs after their last new part.
         * Everything else is forgotten. Returns the milliseconds left, 0 when nothing stays.
         */
        long keepEncrypted(long keepMs) {
            long now = clock.getAsLong(), left = 0;
            groups.values().removeIf(g -> !"A".equals(g.meta.get("a")) || now - g.at >= keepMs);
            fountains.values().removeIf(f -> !"A".equals(f.meta.get("a")) || now - f.at >= keepMs);
            for (Group g : groups.values()) left = Math.max(left, keepMs - (now - g.at));
            for (Fountain f : fountains.values()) left = Math.max(left, keepMs - (now - f.at));
            done.clear();
            plainSeen.clear();
            items.clear();
            return left;
        }

        void clear() {
            groups.clear();
            fountains.clear();
            done.clear();
            plainSeen.clear();
            items.clear();
        }
    }

    static Item finish(Map<String, Object> meta, byte[] blob) throws QvException {
        if (!sha16(blob).equals(String.valueOf(meta.get("h")))) {
            throw new QvException("The integrity check failed. The content is damaged.");
        }
        String alg = String.valueOf(meta.get("a"));
        if ("R".equals(alg)) throw new QvException(KEYS_MESSAGE);
        if ("A".equals(alg)) {
            checkEncrypted(blob);
            return new Item(alg, "encrypted", "", blob, false);
        }
        if (!"N".equals(alg)) throw new QvException("Unknown QR content.");
        byte[] data = Long.valueOf(1).equals(meta.get("c")) ? gunzipLimited(blob) : blob;
        boolean file = "f".equals(meta.get("k"));
        String name = file ? safeFileName(String.valueOf(meta.get("n"))) : "";
        return new Item("N", file ? "file" : "text", name, data, false);
    }

    // ------------------------------------------------------------- checks (as the desktop)

    /** Same rule as File Secure Suite 3 and QRVaultLink desktop: 12 to 128 characters.
     *  Null if acceptable, else the reason. */
    static String passwordProblem(char[] pw) {
        if (pw == null) return "Enter the password.";
        try {
            Fss3.checkPasswordPolicy(new String(pw));
            return null;
        } catch (Fss3.FssException e) {
            return e.getMessage();
        }
    }

    static final String PUBLIC_KEY_MESSAGE = "This is a public key and not encrypted content. Add it to Contacts in File "
            + "Secure Suite 3.";
    static final String KEYS_MESSAGE = "These QR codes were made with an earlier QRVaultLink for a public key (RSA). This version does "
            + "not use keys.";
    static final String FSS2_MESSAGE = "This content uses the FSS2 format of an earlier QRVaultLink. Open it in File Secure Suite 3 on "
            + "a computer.";

    /** An encrypted blob this version can open: FSS3 with a password, text or file. */
    static void checkEncrypted(byte[] blob) throws QvException {
        if (blob.length > 4 && blob[0] == 'F' && blob[1] == 'S' && blob[2] == 'S' && blob[3] == '2') {
            throw new QvException(FSS2_MESSAGE);
        }
        if (blob.length < 75 || blob[0] != 'F' || blob[1] != 'S' || blob[2] != 'S' || blob[3] != '3') {
            throw new QvException("The content is damaged.");
        }
        if (blob[5] != 1) {
            throw new QvException("This content was encrypted with keys and QRVaultLink cannot open it. Use File Secure "
                    + "Suite 3 with your private key.");
        }
        if (blob[7] == Fss3.CONTENT_MESSAGE) {
            throw new QvException("This message has attached files and QRVaultLink cannot open it. Open it in File Secure "
                    + "Suite 3 or FSS3 Mobile with the same password.");
        }
        if (blob[7] == 4) throw new QvException(PUBLIC_KEY_MESSAGE);
        if (blob[7] == 3) {
            throw new QvException("This is a private key and not encrypted content. Use it in File Secure Suite 3.");
        }
        if (blob[7] != Fss3.CONTENT_TEXT && blob[7] != Fss3.CONTENT_FILE) {
            throw new QvException("Open this content in File Secure Suite 3.");
        }
    }

    /** Safe file name (no folders, no reserved characters), as before. */
    static String safeFileName(String raw) {
        String n = raw == null ? "" : raw.replace('\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            b.append(c < 32 || c == 127 || "<>:\"/\\|?*".indexOf(c) >= 0 ? '_' : c);
        }
        String s = b.toString().trim();
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        if (s.isEmpty() || s.equals("..")) s = "file";
        while (s.getBytes(StandardCharsets.UTF_8).length > 254) {   // desktop limit
            int dot = s.lastIndexOf('.');
            String ext = dot > 0 && s.length() - dot <= 16 ? s.substring(dot) : "";
            String stem = s.substring(0, s.length() - ext.length());
            s = stem.substring(0, Math.max(1, stem.length() - 8)) + ext;
        }
        return s;
    }

    private static final Set<String> EXECUTABLE_EXTS = new HashSet<>(Arrays.asList(
            ".exe", ".com", ".scr", ".pif", ".cpl", ".msi", ".msix", ".msp", ".dll", ".ocx", ".sys", ".drv",
            ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".reg",
            ".lnk", ".url", ".scf", ".sh", ".bash", ".command", ".app", ".bin", ".run", ".elf", ".apk", ".jar",
            ".deb", ".rpm", ".py", ".pyc", ".pyw", ".pl", ".rb", ".php"));

    /** Programs and scripts are refused, by extension and by file signature (renaming does not help). */
    static void ensureNotExecutable(String name, byte[] data) throws QvException {
        String n = name == null ? "" : name.toLowerCase(java.util.Locale.ROOT);
        int dot = n.lastIndexOf('.');
        String ext = dot >= 0 ? n.substring(dot) : "";
        boolean magic = data.length >= 2 && ((data[0] == 'M' && data[1] == 'Z') || (data[0] == '#' && data[1] == '!'));
        if (data.length >= 4) {
            int m = ((data[0] & 0xff) << 24) | ((data[1] & 0xff) << 16) | ((data[2] & 0xff) << 8) | (data[3] & 0xff);
            magic |= m == 0x7f454c46 || m == 0xcafebabe || m == 0xfeedface || m == 0xfeedfacf
                    || m == 0xcefaedfe || m == 0xcffaedfe;
        }
        if (EXECUTABLE_EXTS.contains(ext) || magic) {
            throw new QvException("Programs and scripts are not accepted for security reasons.");
        }
    }

    /** Name of saved QR files: name + suffix + timestamp, as on the desktop. */
    static String fileStem(String name) {
        String n = safeFileName(name == null || name.isEmpty() ? "message" : name);
        int dot = n.lastIndexOf('.');
        if (dot > 0) n = n.substring(0, dot);
        n = n.replaceAll("[^\\p{L}\\p{N}_.-]+", "_").replaceAll("^[._]+|[._]+$", "");
        if (n.length() > 60) n = n.substring(0, 60);
        return n.isEmpty() ? "file" : n;
    }

    static String suffix(String alg) {
        return "A".equals(alg) ? "aes" : "plain";
    }

    static String timestamp() {
        return new java.text.SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", java.util.Locale.ROOT).format(new java.util.Date());
    }

    // ------------------------------------------------------------- SHAKE-128

    /** Minimal Keccak / SHAKE-128 (FIPS 202): Android has no SHAKE in its JCA providers. */
    static final class Shake128 {
        private static final long[] RC = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
            0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L};
        private static final int[] ROT = {
            0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};
        private static final int RATE = 168;

        static byte[] digest(byte[] in, int outLen) {
            long[] s = new long[25];
            int off = 0;
            byte[] block = new byte[RATE];
            while (in.length - off >= RATE) {
                absorb(s, in, off);
                off += RATE;
            }
            Arrays.fill(block, (byte) 0);
            System.arraycopy(in, off, block, 0, in.length - off);
            block[in.length - off] ^= 0x1F;
            block[RATE - 1] ^= (byte) 0x80;
            absorb(s, block, 0);
            byte[] out = new byte[outLen];
            int pos = 0;
            while (true) {
                for (int i = 0; i < RATE && pos < outLen; i++, pos++) {
                    out[pos] = (byte) (s[i / 8] >>> (8 * (i % 8)));
                }
                if (pos >= outLen) return out;
                permute(s);
            }
        }

        private static void absorb(long[] s, byte[] b, int off) {
            for (int i = 0; i < RATE / 8; i++) {
                long v = 0;
                for (int j = 7; j >= 0; j--) v = (v << 8) | (b[off + i * 8 + j] & 0xffL);
                s[i] ^= v;
            }
            permute(s);
        }

        private static void permute(long[] a) {
            long[] c = new long[5], b = new long[25];
            for (int round = 0; round < 24; round++) {
                for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
                for (int x = 0; x < 5; x++) {
                    long d = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
                    for (int y = 0; y < 25; y += 5) a[y + x] ^= d;
                }
                for (int x = 0; x < 5; x++) {
                    for (int y = 0; y < 5; y++) {
                        b[y + 5 * ((2 * x + 3 * y) % 5)] = Long.rotateLeft(a[x + 5 * y], ROT[x + 5 * y]);
                    }
                }
                for (int y = 0; y < 25; y += 5) {
                    for (int x = 0; x < 5; x++) a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
                }
                a[0] ^= RC[round];
            }
        }
    }
}
