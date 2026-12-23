package org.qrvaultlink.mobile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Texts of the ecosystem (File Secure Suite 3, SonarLink, QRVaultLink). The same code is in the
 * three mobile apps (and in Python in the three desktop apps): a text copied from a normal QR reader
 * (QRVaultLink QR) or from a normal ggwave receiver (SonarLink packets) gives back the FSS3
 * container, or the content when it was not encrypted. The formats of QR codes and packets do not
 * change.
 */
final class Eco {
    private Eco() { }

    static final class EcoException extends Exception {
        EcoException(String m) { super(m); }
    }

    /** What was found: an FSS3 container, or plain content (not encrypted). */
    static final class Result {
        final String source;      // "SonarLink" or "QRVaultLink"
        final byte[] container;   // FSS3, or null
        final byte[] plain;       // when not encrypted, or null
        final boolean file;
        final String name;
        Result(String s, byte[] c, byte[] p, boolean f, String n) { source = s; container = c; plain = p; file = f; name = n; }
    }

    static final String B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    static final int MAX_BLOB = 300 * 1024;
    static final int MAX_TEXT = 2 * 1024 * 1024;
    private static final Pattern SL_CHAT = Pattern.compile("SL3\\|([AKR])\\|([a-z2-9]{2})([1-9])([1-9])\\|([A-Za-z0-9+/=]*)");
    private static final Pattern SL_HEAD = Pattern.compile("SL3\\|H\\|([A-Z0-9]{2,4})\\|(\\d{2})\\|([0-9a-fA-F]{64})");
    private static final Pattern SL_DATA = Pattern.compile("SL3\\|D\\|(\\d{2})\\|([A-Za-z0-9+/=]+)");

    /** Null if the text is neither SonarLink packets nor a QRVaultLink QR text. */
    static Result parse(String text) throws EcoException {
        if (text == null || text.length() > MAX_TEXT) return null;
        if (text.contains("SL3|") && (SL_HEAD.matcher(text).find() || SL_DATA.matcher(text).find()
                || SL_CHAT.matcher(text).find())) {
            return sonarLink(text);
        }
        if (text.contains("\"q\"") && text.contains("\"id\"")) {
            List<Object[]> blocks = qrBlocks(text);
            if (!blocks.isEmpty()) {
                try {
                    return qr(blocks);
                } catch (EcoException first) {
                    Result repaired = null;
                    try {
                        repaired = repair(text);
                    } catch (EcoException ignored) {
                        // the first reason is the useful one
                    }
                    if (repaired == null) throw first;
                    return repaired;
                }
            }
        }
        if (text.indexOf('{') >= 0 && Q_FIELD.matcher(text).find()) return repair(text);
        return null;
    }

    private static final String QUOTES = "\u201c\u201d\u201e\u00ab\u00bb";
    private static final Pattern Q_FIELD = Pattern.compile("[\"" + QUOTES + "]q[\"" + QUOTES + "]");

    /** A QR text changed by the reader that copied it: header and data joined in one line, line breaks turned
     *  into spaces, curly quotes, non-breaking spaces. Every attempt must pass the SHA-256 of the set, so a wrong
     *  repair is never accepted. Null if this is no QR text. */
    private static Result repair(String original) throws EcoException {
        String text = original.replaceAll("[\u200b\u200e\u200f\u2060\ufeff\u0000]", "").replaceAll("[\u00a0\u202f\u2007]", " ");
        String straight = text.replaceAll("[" + QUOTES + "]", "\"");
        EcoException problem = null;
        for (String v : straight.equals(text) ? new String[]{text} : new String[]{text, straight}) {
            List<Map<String, Object>> heads = new ArrayList<>();
            List<int[]> spans = new ArrayList<>();
            int pos = v.indexOf('{');
            for (int tries = 0; pos >= 0 && heads.size() <= 120 && tries < 500; tries++) {
                int[] p = {pos};
                Map<String, Object> h = parseObject(v, p);
                int next = pos + 1;
                if (h != null && h.containsKey("q") && h.containsKey("id")) {
                    heads.add(h);
                    spans.add(new int[]{pos, p[0]});
                    next = p[0];
                }
                pos = v.indexOf('{', next);
            }
            if (heads.isEmpty()) continue;
            for (int lead = 1; lead >= 0; lead--) {              // the line break after the header became a space?
                for (int tail = 0; tail < 4; tail++) {           // spaces at the end of the data: 1 strip, 2 pad
                    List<Object[]> blocks = new ArrayList<>();
                    for (int n = 0; n < heads.size(); n++) {
                        String b = v.substring(spans.get(n)[1], n + 1 < heads.size() ? spans.get(n + 1)[0] : v.length())
                                .replace("\r", "");
                        if (lead == 1 && (b.startsWith(" ") || b.startsWith("\n"))) b = b.substring(1);
                        b = b.replace("\n", "");
                        if ((tail & 1) != 0) while (b.endsWith(" ")) b = b.substring(0, b.length() - 1);
                        if ((tail & 2) != 0) while (b.length() % 3 != 0) b += " ";
                        blocks.add(new Object[]{heads.get(n), b});
                    }
                    try {
                        return qr(blocks);
                    } catch (EcoException e) {
                        if (problem == null) problem = e;
                    }
                }
            }
        }
        if (problem != null) throw problem;
        return null;
    }

    // ---------------------------------------------------------------- QRVaultLink

    private static List<Object[]> qrBlocks(String text) {
        List<Object[]> blocks = new ArrayList<>();
        Map<String, Object> meta = null;
        StringBuilder body = new StringBuilder();
        for (String line : text.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1)) {
            String s = line.trim();
            Map<String, Object> head = null;
            if (s.startsWith("{") && s.endsWith("}") && s.contains("\"id\"")) head = parseObject(s);
            if (head != null && head.containsKey("q")) {
                if (meta != null) blocks.add(new Object[]{meta, body.toString()});
                meta = head;
                body = new StringBuilder();
            } else if (meta != null) {
                body.append(line.replace("\u0000", ""));
            }
        }
        if (meta != null) blocks.add(new Object[]{meta, body.toString()});
        return blocks;
    }

    @SuppressWarnings("unchecked")
    private static Result qr(List<Object[]> blocks) throws EcoException {
        Map<String, Object[]> groups = new LinkedHashMap<>();     // id -> {meta, total, TreeMap parts}
        for (Object[] b : blocks) {
            Map<String, Object> meta = (Map<String, Object>) b[0];
            String body = (String) b[1];
            if (Long.valueOf(1).equals(meta.get("q")) || Long.valueOf(1).equals(meta.get("v"))) {
                throw new EcoException("This is a QR code of QRVaultLink 1.0. Open it with QRVaultLink on a computer.");
            }
            if (!Long.valueOf(2).equals(meta.get("q"))) throw new EcoException("Unknown QRVaultLink QR code.");
            if (Long.valueOf(1).equals(meta.get("f"))) {
                throw new EcoException("This is a single frame of an animated QR. Read the whole animation with the camera or from the "
                        + "video.");
            }
            Object io = meta.get("i"), to = meta.get("t");
            if (!(io instanceof Long) || !(to instanceof Long)) throw new EcoException("The text of the QR code has invalid numbers.");
            long i = (Long) io, t = (Long) to;
            if (i < 1 || i > t || t > 120) throw new EcoException("The text of the QR code has invalid numbers.");
            String id = String.valueOf(meta.get("id"));
            if (id.length() > 64) id = id.substring(0, 64);
            Object[] g = groups.get(id);
            if (g == null) {
                g = new Object[]{meta, (int) t, new TreeMap<Integer, String>()};
                groups.put(id, g);
            }
            if ((Integer) g[1] != t) throw new EcoException("These parts belong to different sets.");
            while (body.endsWith("\n")) body = body.substring(0, body.length() - 1);
            ((TreeMap<Integer, String>) g[2]).put((int) i, body);
        }
        List<Object[]> complete = new ArrayList<>();
        for (Object[] g : groups.values()) if (((TreeMap<Integer, String>) g[2]).size() == (Integer) g[1]) complete.add(g);
        if (complete.isEmpty()) {
            Object[] g = groups.values().iterator().next();
            TreeMap<Integer, String> parts = (TreeMap<Integer, String>) g[2];
            int total = (Integer) g[1];
            throw new EcoException("Only " + parts.size() + " of " + total + " QR codes of this set were pasted. Still missing: "
                    + missingList(parts.keySet(), 1, total) + ". Paste all of them together.");
        }
        if (complete.size() > 1) throw new EcoException("The text contains more than one set of QR codes. Paste one set at a time.");
        Object[] g = complete.get(0);
        Map<String, Object> meta = (Map<String, Object>) g[0];
        TreeMap<Integer, String> parts = (TreeMap<Integer, String>) g[2];
        byte[] blob;
        if ("b45".equals(meta.get("e"))) {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            for (String p : parts.values()) {
                byte[] d = b45decode(p);
                o.write(d, 0, d.length);
                if (o.size() > MAX_BLOB) throw new EcoException("The QR content is too large.");
            }
            blob = o.toByteArray();
        } else {
            StringBuilder all = new StringBuilder();
            for (String p : parts.values()) all.append(p);
            try {
                blob = Base64.getDecoder().decode(all.toString());
            } catch (IllegalArgumentException e) {
                throw new EcoException("The text of the QR code is damaged. Copy it again from the QR reader.");
            }
            if (blob.length > MAX_BLOB) throw new EcoException("The QR content is too large.");
        }
        if (!sha256Hex(blob).substring(0, 16).equals(String.valueOf(meta.get("h")))) {
            throw new EcoException("The text failed the integrity check. Copy it again from the QR reader.");
        }
        String alg = String.valueOf(meta.get("a"));
        if ("R".equals(alg)) {
            throw new EcoException("These QR codes were made with an earlier QRVaultLink for a public key (RSA). This version does "
                    + "not use keys.");
        }
        if ("A".equals(alg)) return new Result("QRVaultLink", checkFss3(blob, "QRVaultLink"), null, false, "");
        if (!"N".equals(alg)) throw new EcoException("Unknown QR content.");
        byte[] data = Long.valueOf(1).equals(meta.get("c")) ? gunzip(blob) : blob;
        boolean file = "f".equals(meta.get("k"));
        return new Result("QRVaultLink", null, data, file, file ? safeName(String.valueOf(meta.get("n"))) : "");
    }

    // ---------------------------------------------------------------- SonarLink

    private static Result sonarLink(String text) throws EcoException {
        Matcher h = SL_HEAD.matcher(text);
        String[] head = null;
        while (h.find()) head = new String[]{h.group(1), h.group(2), h.group(3)};
        Matcher d = SL_DATA.matcher(text);
        Map<Integer, String> datas = new HashMap<>();
        boolean anyData = false;
        while (d.find()) {
            anyData = true;
            datas.put(Integer.parseInt(d.group(1)), d.group(2));
        }
        if (head != null || anyData) {
            if (head == null) {
                throw new EcoException("The first SonarLink packet (SL3|H) is missing. Paste all the packets, from the first to the "
                        + "last.");
            }
            String kind = head[0];
            if (kind.equals("PUB") || kind.equals("PRV") || kind.equals("FS2")) {
                throw new EcoException("This was sent by an earlier SonarLink with the FSS2 format or RSA keys. An FSS2 file can be "
                        + "opened in File Secure Suite 3 on a computer.");
            }
            int count = Integer.parseInt(head[1]);
            List<Integer> have = new ArrayList<>();
            StringBuilder all = new StringBuilder();
            for (int n = 0; n < count; n++) {
                String p = datas.get(n);
                if (p != null) {
                    have.add(n + 1);
                    all.append(p);
                }
            }
            if (have.size() < count) {
                throw new EcoException(have.size() + " of " + count + " SonarLink packets were pasted. Still missing: "
                        + missingList(have, 1, count) + ". Ask the sender to repeat the transmission.");
            }
            byte[] payload;
            try {
                payload = Base64.getDecoder().decode(all.toString());
            } catch (IllegalArgumentException e) {
                throw new EcoException("The SonarLink packets are damaged. Ask the sender to repeat the transmission.");
            }
            if (!sha256Hex(payload).equalsIgnoreCase(head[2])) {
                throw new EcoException("The integrity check failed because a packet was received incorrectly. Ask the sender to repeat "
                        + "the transmission.");
            }
            if (kind.equals("FS3")) return new Result("SonarLink", checkFss3(payload, "SonarLink"), null, false, "");
            if (kind.equals("TXT")) {
                int z = -1;
                for (int i = 0; i < payload.length; i++) if (payload[i] == 0) { z = i; break; }
                if (z < 0) throw new EcoException("The SonarLink file has no name.");
                byte[] data = new byte[payload.length - z - 1];
                System.arraycopy(payload, z + 1, data, 0, data.length);
                return new Result("SonarLink", null, data, true,
                        safeName(new String(payload, 0, z, StandardCharsets.UTF_8)));
            }
            throw new EcoException("Unknown SonarLink content (" + kind + ").");
        }
        Matcher c = SL_CHAT.matcher(text);
        Map<String, Object[]> msgs = new LinkedHashMap<>();       // id -> {kind, n, TreeMap parts}
        while (c.find()) {
            String kind = c.group(1), id = c.group(2);
            int i = Integer.parseInt(c.group(3)), n = Integer.parseInt(c.group(4));
            Object[] m = msgs.get(id);
            if (m == null) {
                m = new Object[]{kind, n, new TreeMap<Integer, String>()};
                msgs.put(id, m);
            }
            if ((Integer) m[1] != n || !m[0].equals(kind)) throw new EcoException("These packets belong to different SonarLink messages.");
            @SuppressWarnings("unchecked") TreeMap<Integer, String> parts = (TreeMap<Integer, String>) m[2];
            parts.put(i, c.group(5));
        }
        List<Object[]> complete = new ArrayList<>();
        for (Object[] m : msgs.values()) {
            @SuppressWarnings("unchecked") TreeMap<Integer, String> parts = (TreeMap<Integer, String>) m[2];
            if (parts.size() == (Integer) m[1]) complete.add(m);
        }
        if (complete.isEmpty()) {
            Object[] m = msgs.values().iterator().next();
            @SuppressWarnings("unchecked") TreeMap<Integer, String> parts = (TreeMap<Integer, String>) m[2];
            throw new EcoException(parts.size() + " of " + m[1] + " packets of this SonarLink message were pasted. Still missing: "
                    + missingList(parts.keySet(), 1, (Integer) m[1]) + ".");
        }
        if (complete.size() > 1) throw new EcoException("The text contains more than one SonarLink message. Paste one at a time.");
        Object[] m = complete.get(0);
        if (!"A".equals(m[0])) {
            throw new EcoException("This message comes from an RSA chat of an earlier SonarLink. This version does not use keys.");
        }
        @SuppressWarnings("unchecked") TreeMap<Integer, String> parts = (TreeMap<Integer, String>) m[2];
        StringBuilder all = new StringBuilder();
        for (String p : parts.values()) all.append(p);
        byte[] blob;
        try {
            blob = Base64.getDecoder().decode(all.toString());
        } catch (IllegalArgumentException e) {
            throw new EcoException("The SonarLink packets are damaged. Ask the sender to repeat the transmission.");
        }
        return new Result("SonarLink", checkFss3(blob, "SonarLink"), null, false, "");
    }

    // ---------------------------------------------------------------- helpers

    private static String missingList(java.util.Collection<Integer> have, int from, int to) {
        StringBuilder b = new StringBuilder();
        int shown = 0;
        for (int n = from; n <= to; n++) {
            if (have.contains(n)) continue;
            if (shown == 20) { b.append("…"); break; }
            b.append(shown == 0 ? "" : ", ").append(n);
            shown++;
        }
        return b.toString();
    }

    private static byte[] checkFss3(byte[] blob, String source) throws EcoException {
        if (blob.length >= 4 && blob[0] == 'F' && blob[1] == 'S' && blob[2] == 'S' && blob[3] == '2') {
            throw new EcoException("This content uses the FSS2 format of an earlier " + source + ". Open it in File Secure Suite 3 on a computer.");
        }
        if (blob.length < 8 || blob[0] != 'F' || blob[1] != 'S' || blob[2] != 'S' || blob[3] != '3') {
            throw new EcoException("The " + source + " text does not contain FSS3 content.");
        }
        return blob;
    }

    static byte[] b45decode(String text) throws EcoException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        int i = 0;
        while (i < text.length()) {
            int rem = text.length() - i;
            if (rem >= 3) {
                int n = val(text.charAt(i)) + val(text.charAt(i + 1)) * 45 + val(text.charAt(i + 2)) * 2025;
                if (n > 0xFFFF) throw damagedB45();
                o.write(n >> 8);
                o.write(n & 0xFF);
                i += 3;
            } else if (rem == 2) {
                int n = val(text.charAt(i)) + val(text.charAt(i + 1)) * 45;
                if (n > 0xFF) throw damagedB45();
                o.write(n);
                i += 2;
            } else {
                throw damagedB45();
            }
        }
        return o.toByteArray();
    }

    private static EcoException damagedB45() {
        return new EcoException("The text of the QR code is damaged. Copy it again from the QR reader.");
    }

    private static int val(char c) throws EcoException {
        int v = B45.indexOf(c);
        if (v < 0) throw damagedB45();
        return v;
    }

    private static byte[] gunzip(byte[] data) throws EcoException {
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(data))) {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                o.write(buf, 0, n);
                if (o.size() > MAX_BLOB) throw new EcoException("The QR content is too large.");
            }
            return o.toByteArray();
        } catch (java.io.IOException e) {
            throw new EcoException("The QR content is damaged.");
        }
    }

    static String sha256Hex(byte[] data) {
        try {
            StringBuilder b = new StringBuilder();
            for (byte x : MessageDigest.getInstance("SHA-256").digest(data)) b.append(String.format("%02x", x & 0xff));
            return b.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String safeName(String raw) {
        String n = raw == null ? "" : raw.replace('\\', '/');
        n = n.substring(n.lastIndexOf('/') + 1);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n.length(); i++) {
            char ch = n.charAt(i);
            b.append(ch < 32 || ch == 127 || "<>:\"/\\|?*".indexOf(ch) >= 0 ? '_' : ch);
        }
        String s = b.toString().trim();
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return s.isEmpty() || s.equals("..") ? "file" : s;
    }

    /** Minimal JSON object reader for QR headers (strings, integers, true/false/null). */
    static Map<String, Object> parseObject(String s) {
        return parseObject(s, new int[]{0});
    }

    /** From position p[0]; on success p[0] is just after the closing brace. */
    private static Map<String, Object> parseObject(String s, int[] p) {
        try {
            skip(s, p);
            if (s.charAt(p[0]++) != '{') return null;
            Map<String, Object> m = new HashMap<>();
            skip(s, p);
            if (s.charAt(p[0]) == '}') { p[0]++; return m; }
            while (true) {
                skip(s, p);
                String k = str(s, p);
                skip(s, p);
                if (s.charAt(p[0]++) != ':') return null;
                skip(s, p);
                char c = s.charAt(p[0]);
                Object v;
                if (c == '"') {
                    v = str(s, p);
                } else if (c == '-' || Character.isDigit(c)) {
                    int st = p[0]++;
                    while (p[0] < s.length() && (Character.isDigit(s.charAt(p[0])) || ".eE+-".indexOf(s.charAt(p[0])) >= 0)) p[0]++;
                    String num = s.substring(st, p[0]);
                    v = num.matches("-?\\d{1,18}") ? (Object) Long.parseLong(num) : (Object) Double.parseDouble(num);
                } else if (s.startsWith("true", p[0])) { v = Boolean.TRUE; p[0] += 4;
                } else if (s.startsWith("false", p[0])) { v = Boolean.FALSE; p[0] += 5;
                } else if (s.startsWith("null", p[0])) { v = null; p[0] += 4;
                } else return null;
                m.put(k, v);
                skip(s, p);
                char e = s.charAt(p[0]++);
                if (e == '}') return m;
                if (e != ',') return null;
            }
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void skip(String s, int[] p) {
        while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) p[0]++;
    }

    private static String str(String s, int[] p) {
        if (s.charAt(p[0]++) != '"') throw new IllegalArgumentException();
        StringBuilder b = new StringBuilder();
        while (true) {
            char c = s.charAt(p[0]++);
            if (c == '"') return b.toString();
            if (c == '\\') {
                char e = s.charAt(p[0]++);
                switch (e) {
                    case 'n': b.append('\n'); break;
                    case 't': b.append('\t'); break;
                    case 'r': b.append('\r'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'u': b.append((char) Integer.parseInt(s.substring(p[0], p[0] + 4), 16)); p[0] += 4; break;
                    default: b.append(e);
                }
            } else {
                b.append(c);
            }
        }
    }
}
