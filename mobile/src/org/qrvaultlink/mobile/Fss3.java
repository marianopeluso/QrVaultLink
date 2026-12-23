package org.qrvaultlink.mobile;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.HKDFParameters;

/**
 * FSS3 engine for Android — password mode only (AES-256-GCM, key derived with
 * Argon2id then HKDF-SHA-256). This is the Java twin of the Python core's
 * password path; it follows the same binary format (FSS3_FORMATO_BINARIO.md)
 * so a container made here opens on FSS desktop and vice versa.
 *
 * It does NOT do the keys (X25519 + ML-KEM-1024) mode: the phone is a
 * password utility. It can still DECRYPT every password container, including
 * ones written with a generated passphrase (kind 0x02) by the desktop.
 *
 * Pure BouncyCastle + Android JCA. No key files, no private keys.
 *
 * Copied from FSS3 Mobile (FssCrypto.java, verified against the FSS3 test vectors).
 */
public final class Fss3 {

    public static class FssException extends Exception {
        public FssException(String m) { super(m); }
    }
    /** The password/secret does not open this container. */
    public static final class WrongSecret extends FssException {
        public WrongSecret(String m) { super(m); }
    }
    /** Right secret, but the data is damaged or altered. */
    public static final class Damaged extends FssException {
        public Damaged(String m) { super(m); }
    }

    // ---- format constants (must match the Python core) ----
    private static final byte[] MAGIC = {'F', 'S', 'S', '3'};
    private static final int FORMAT_VERSION = 1;
    private static final int MODE_PASSWORD = 1;   // suite 1 = Argon2id/HKDF/AES-256-GCM
    private static final int MODE_KEYS = 2;        // not handled here (decrypt refused)
    private static final int SUITE_PASSWORD = 1;

    public static final int CONTENT_TEXT = 1;
    public static final int CONTENT_FILE = 2;
    public static final int CONTENT_PRIVATE_KEY = 3;
    public static final int CONTENT_PUBLIC_KEY = 4;
    public static final int CONTENT_MESSAGE = 5;
    public static final int MAX_MESSAGE_ATTACHMENTS = 5;

    private static final int PW_FREE = 1;         // used exactly as typed (NFC)
    private static final int PW_PASSPHRASE = 2;   // generated passphrase: case/space tolerant

    // Argon2id: what we write, and the range we accept when opening (= Python core 2.0.2).
    private static final int ARGON2_MEM_KIB = 64 * 1024;
    private static final int ARGON2_PASSES = 3;
    private static final int ARGON2_LANES = 4;
    private static final int ARGON2_MEM_MIN = 19 * 1024, ARGON2_MEM_MAX = 128 * 1024;
    private static final int ARGON2_PASS_MIN = 2, ARGON2_PASS_MAX = 6;
    private static final int ARGON2_LANE_MIN = 1, ARGON2_LANE_MAX = 4;

    private static final int SALT = 16, CHECK = 16, NONCE = 12, TAG = 16, KEY = 32;
    private static final int COMMON = 8;                 // magic+ver+mode+suite+content
    private static final int PW_BLOCK = 1 + 4 + 1 + 1;   // kind + mem + passes + lanes
    private static final int HEADER_PW = COMMON + PW_BLOCK + SALT + CHECK + NONCE; // 59

    public static final int PASSWORD_MIN = 12, PASSWORD_MAX = 128;
    public static final long MAX_TEXT = 1024L * 1024;
    public static final long MAX_FILE = 1024L * 1024 * 1024;
    private static final long MAX_CONTAINER = HEADER_PW + MAX_FILE + 255 + 1 + TAG + 4096;

    private static final byte[] KEY_INFO = "aes-256-gcm key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CHECK_INFO = "check value".getBytes(StandardCharsets.US_ASCII);

    public static final String MSG_BEGIN = "-----BEGIN FSS3 MESSAGE-----";
    public static final String MSG_END = "-----END FSS3 MESSAGE-----";

    private static final SecureRandom RNG = new SecureRandom();

    private Fss3() { }

    // =====================================================================
    // Password rules and generators (two options: free >=12, or generated)
    // =====================================================================
    private static final String PRINTABLE_ASCII;   // 0x21..0x7E
    static {
        StringBuilder b = new StringBuilder();
        for (int c = 0x21; c <= 0x7E; c++) b.append((char) c);
        PRINTABLE_ASCII = b.toString();
    }
    public static final int GENERATED_LENGTH = 12;   // ~78.7 bits

    /** 12 random characters from the 94 printable ASCII symbols. */
    public static String generateCharacters() {
        StringBuilder s = new StringBuilder(GENERATED_LENGTH);
        for (int i = 0; i < GENERATED_LENGTH; i++) {
            s.append(PRINTABLE_ASCII.charAt(RNG.nextInt(PRINTABLE_ASCII.length())));
        }
        return s.toString();
    }

    private static String nfc(String s) {
        return Normalizer.normalize(s, Normalizer.Form.NFC);
    }

    /** Hard rule for encryption: 12..128 characters after NFC. */
    public static void checkPasswordPolicy(String password) throws FssException {
        int n = nfc(password).codePointCount(0, nfc(password).length());
        if (n < PASSWORD_MIN) throw new FssException("The password needs at least 12 characters.");
        if (n > PASSWORD_MAX) throw new FssException("The password can have at most 128 characters.");
    }

    private static byte[] passwordBytes(String password, int kind) {
        String s = nfc(password);
        if (kind == PW_PASSPHRASE) {
            // tolerant: trim, lower-case, split on runs of space and/or '-', join with '-'
            s = s.trim().toLowerCase(java.util.Locale.ROOT);   // same result in every phone language
            String[] parts = s.split("[ \\-]+");
            StringBuilder b = new StringBuilder();
            for (String p : parts) {
                if (p.isEmpty()) continue;
                if (b.length() > 0) b.append('-');
                b.append(p);
            }
            s = b.toString();
        }
        return s.getBytes(StandardCharsets.UTF_8);
    }

    // =====================================================================
    // Encryption (password mode only)
    // =====================================================================
    public static byte[] encryptWithPassword(byte[] plaintext, int contentType, String password)
            throws FssException {
        if (contentType == CONTENT_PRIVATE_KEY || contentType == CONTENT_PUBLIC_KEY) {
            throw new FssException("This content type is not produced on mobile.");
        }
        checkPasswordPolicy(password);
        checkPlaintext(contentType, plaintext);
        byte[] salt = new byte[SALT]; RNG.nextBytes(salt);
        byte[] prefix = fixedPrefix(MODE_PASSWORD, contentType);
        byte[] head = new byte[COMMON + PW_BLOCK + SALT];
        System.arraycopy(prefix, 0, head, 0, COMMON);
        int p = COMMON;
        head[p++] = (byte) PW_FREE;                 // mobile always writes "free" (also for generated)
        putInt(head, p, ARGON2_MEM_KIB); p += 4;
        head[p++] = (byte) ARGON2_PASSES;
        head[p++] = (byte) ARGON2_LANES;
        System.arraycopy(salt, 0, head, p, SALT);
        byte[] ikm = argon2(passwordBytes(password, PW_FREE), salt, ARGON2_MEM_KIB, ARGON2_PASSES, ARGON2_LANES);
        return seal(head, ikm, salt, prefix, plaintext);
    }

    private static byte[] seal(byte[] headNoTail, byte[] ikm, byte[] salt, byte[] prefix, byte[] plaintext)
            throws FssException {
        byte[] key = hkdf(ikm, salt, info(KEY_INFO, prefix), KEY);
        byte[] check = hkdf(ikm, salt, info(CHECK_INFO, prefix), CHECK);
        byte[] nonce = new byte[NONCE]; RNG.nextBytes(nonce);
        byte[] header = concat(headNoTail, check, nonce);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG * 8, nonce));
            c.updateAAD(header);
            byte[] body = c.doFinal(plaintext);
            return concat(header, body);
        } catch (Exception e) {
            throw new FssException("Encryption failed.");
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(ikm, (byte) 0);
        }
    }

    // =====================================================================
    // Decryption (accepts both password kinds for interop)
    // =====================================================================
    /** Returns {contentType, plaintext}. */
    public static Object[] decrypt(byte[] container, String password) throws FssException {
        Parsed pp = parse(container);
        if (pp.mode != MODE_PASSWORD) {
            throw new FssException("This content was encrypted with keys. Open it in File Secure Suite 3.");
        }
        if (nfc(password).codePointCount(0, nfc(password).length()) > PASSWORD_MAX) throw new WrongSecret("Wrong password.");
        byte[] ikm = argon2(passwordBytes(password, pp.kind), pp.salt, pp.mem, pp.passes, pp.lanes);
        byte[] key = hkdf(ikm, pp.salt, info(KEY_INFO, pp.prefix), KEY);
        byte[] check = hkdf(ikm, pp.salt, info(CHECK_INFO, pp.prefix), CHECK);
        Arrays.fill(ikm, (byte) 0);
        if (!MessageDigest.isEqual(check, pp.check)) {
            Arrays.fill(key, (byte) 0);
            throw new WrongSecret("Wrong password.");
        }
        byte[] plaintext;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG * 8, pp.nonce));
            c.updateAAD(pp.header);
            plaintext = c.doFinal(pp.body);
        } catch (Exception e) {
            throw new Damaged("The content is damaged or has been altered.");
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        try {
            checkPlaintext(pp.contentType, plaintext);
        } catch (FssException e) {
            throw new Damaged("The decrypted content is not valid for its type.");
        }
        return new Object[]{pp.contentType, plaintext};
    }

    // =====================================================================
    // Parsing
    // =====================================================================
    private static final class Parsed {
        int mode, contentType, kind, mem, passes, lanes;
        byte[] salt, check, nonce, header, body, prefix;
    }

    private static Parsed parse(byte[] data) throws FssException {
        if (data == null || data.length < COMMON || data.length > MAX_CONTAINER)
            throw new FssException("This is not an FSS3 container.");
        for (int i = 0; i < 4; i++) if (data[i] != MAGIC[i])
            throw new FssException("This is not an FSS3 container.");
        int version = data[4] & 0xFF, mode = data[5] & 0xFF, suite = data[6] & 0xFF, content = data[7] & 0xFF;
        if (version != FORMAT_VERSION) throw new FssException("This FSS3 version is not supported. Update QRVaultLink.");
        if (mode == MODE_KEYS) { Parsed k = new Parsed(); k.mode = MODE_KEYS; return k; }
        if (mode != MODE_PASSWORD || suite != SUITE_PASSWORD) throw new FssException("Unsupported FSS3 mode.");
        if (content != CONTENT_TEXT && content != CONTENT_FILE && content != CONTENT_PRIVATE_KEY
                && content != CONTENT_PUBLIC_KEY && content != CONTENT_MESSAGE)
            throw new FssException("Unsupported FSS3 content type.");
        if (data.length < HEADER_PW + TAG) throw new FssException("The container is truncated.");
        int pos = COMMON;
        int kind = data[pos++] & 0xFF;
        if (kind != PW_FREE && kind != PW_PASSPHRASE) throw new FssException("Unsupported password kind.");
        int mem = getInt(data, pos); pos += 4;
        int passes = data[pos++] & 0xFF;
        int lanes = data[pos++] & 0xFF;
        if (mem < ARGON2_MEM_MIN || mem > ARGON2_MEM_MAX || passes < ARGON2_PASS_MIN || passes > ARGON2_PASS_MAX
                || lanes < ARGON2_LANE_MIN || lanes > ARGON2_LANE_MAX || mem < 8 * lanes)
            throw new FssException("Unsupported key-derivation parameters.");
        Parsed p = new Parsed();
        p.mode = mode; p.contentType = content; p.kind = kind; p.mem = mem; p.passes = passes; p.lanes = lanes;
        p.salt = Arrays.copyOfRange(data, pos, pos + SALT); pos += SALT;
        p.check = Arrays.copyOfRange(data, pos, pos + CHECK); pos += CHECK;
        p.nonce = Arrays.copyOfRange(data, pos, pos + NONCE); pos += NONCE;
        p.header = Arrays.copyOfRange(data, 0, pos);
        p.body = Arrays.copyOfRange(data, pos, data.length);
        p.prefix = Arrays.copyOfRange(data, 0, COMMON);
        if (p.body.length < TAG) throw new FssException("Invalid FSS3 content size.");
        return p;
    }

    private static void checkPlaintext(int contentType, byte[] plaintext) throws FssException {
        if (contentType == CONTENT_TEXT && plaintext.length > MAX_TEXT)
            throw new FssException("The text exceeds the size limit.");
        if (contentType == CONTENT_TEXT) {
            // must be valid UTF-8
            java.nio.charset.CharsetDecoder d = StandardCharsets.UTF_8.newDecoder();
            try { d.decode(java.nio.ByteBuffer.wrap(plaintext)); }
            catch (Exception e) { throw new FssException("Text content must be UTF-8."); }
        }
    }

    // =====================================================================
    // Primitives
    // =====================================================================
    private static byte[] argon2(byte[] pw, byte[] salt, int memKiB, int passes, int lanes) {
        Argon2Parameters prm = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt).withMemoryAsKB(memKiB).withIterations(passes).withParallelism(lanes)
                .build();
        Argon2BytesGenerator g = new Argon2BytesGenerator();
        g.init(prm);
        byte[] out = new byte[KEY];
        g.generateBytes(pw, out);
        return out;
    }

    private static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int len) {
        HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA256Digest());
        g.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[len];
        g.generateBytes(out, 0, len);
        return out;
    }

    private static byte[] info(byte[] purpose, byte[] prefix) {
        byte[] out = new byte[4 + 1 + purpose.length + prefix.length];
        System.arraycopy(MAGIC, 0, out, 0, 4);
        out[4] = (byte) purpose.length;
        System.arraycopy(purpose, 0, out, 5, purpose.length);
        System.arraycopy(prefix, 0, out, 5 + purpose.length, prefix.length);
        return out;
    }

    private static byte[] fixedPrefix(int mode, int contentType) {
        return new byte[]{MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3],
                (byte) FORMAT_VERSION, (byte) mode, (byte) SUITE_PASSWORD, (byte) contentType};
    }

    // =====================================================================
    // File content (name + bytes) and text form (armored block)
    // =====================================================================
    private static final int MAX_FILE_NAME_BYTES = 255;

    /** Plaintext of a file container: name (UTF-8) | 0x00 | bytes. */
    public static byte[] packFile(String name, byte[] data) throws FssException {
        String base = name.replace('\\', '/');
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);
        byte[] raw = base.getBytes(StandardCharsets.UTF_8);
        if (raw.length == 0 || raw.length > MAX_FILE_NAME_BYTES) throw new FssException("Invalid file name.");
        for (byte b : raw) if (b == 0) throw new FssException("Invalid file name.");
        if (data.length > MAX_FILE) throw new FssException("The file exceeds the 1 GB limit.");
        byte[] out = new byte[raw.length + 1 + data.length];
        System.arraycopy(raw, 0, out, 0, raw.length);
        out[raw.length] = 0;
        System.arraycopy(data, 0, out, raw.length + 1, data.length);
        return out;
    }

    /** Inverse of packFile: returns {safeName(String), content(byte[])}. */
    public static Object[] unpackFile(byte[] plaintext) throws FssException {
        int pos = -1;
        int limit = Math.min(plaintext.length, MAX_FILE_NAME_BYTES + 1);
        for (int i = 0; i < limit; i++) if (plaintext[i] == 0) { pos = i; break; }
        if (pos <= 0) throw new Damaged("The file name inside the container is not valid.");
        String name;
        try { name = new String(plaintext, 0, pos, StandardCharsets.UTF_8); }
        catch (Exception e) { throw new Damaged("The file name inside the container is not valid."); }
        byte[] data = Arrays.copyOfRange(plaintext, pos + 1, plaintext.length);
        return new Object[]{safeFileName(name), data};
    }

    // =====================================================================
    // Message content (a text with 1..5 attached files) — same layout as the
    // Python core's pack_message, so a message made here opens on FSS desktop.
    //   text length (4, big-endian) | text (UTF-8) | file count (1) |
    //   per file: name length (1) | name (UTF-8) | size (4) | bytes
    // =====================================================================

    private static byte[] storedName(String name) throws FssException {
        String base = name == null ? "" : name.replace('\\', '/');
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);
        byte[] raw = base.getBytes(StandardCharsets.UTF_8);
        if (raw.length == 0 || raw.length > MAX_FILE_NAME_BYTES) throw new FssException("Invalid file name.");
        for (byte b : raw) if (b == 0) throw new FssException("Invalid file name.");
        return raw;
    }

    /** Plaintext of a message container: a text (may be empty) with 1 to 5 files. */
    public static byte[] packMessage(String text, String[] names, byte[][] datas) throws FssException {
        if (names == null || datas == null || names.length != datas.length)
            throw new FssException("Invalid message.");
        int count = names.length;
        if (count < 1 || count > MAX_MESSAGE_ATTACHMENTS)
            throw new FssException("A message has 1 to " + MAX_MESSAGE_ATTACHMENTS + " attached files.");
        byte[] textBytes = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        if (textBytes.length > MAX_TEXT) throw new FssException("The message text exceeds the 1 MB limit.");
        long total = 0;
        for (byte[] d : datas) total += d.length;
        if (total > MAX_FILE) throw new FssException("The attached files exceed the 1 GB limit.");
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] four = new byte[4];
        putInt(four, 0, textBytes.length); bo.write(four, 0, 4);
        bo.write(textBytes, 0, textBytes.length);
        bo.write(count & 0xFF);
        for (int i = 0; i < count; i++) {
            byte[] raw = storedName(names[i]);
            bo.write(raw.length & 0xFF);
            bo.write(raw, 0, raw.length);
            putInt(four, 0, datas[i].length); bo.write(four, 0, 4);
            bo.write(datas[i], 0, datas[i].length);
        }
        return bo.toByteArray();
    }

    /** Inverse of packMessage: returns {text(String), names(String[]), datas(byte[][])}.
     *  Names are made safe and unique (a repeat becomes "name (2).ext"). */
    public static Object[] unpackMessage(byte[] p) throws FssException {
        String bad = "The message inside the container is not valid.";
        if (p.length < 5) throw new Damaged(bad);
        int textLen = getInt(p, 0);
        int pos = 4;
        if (textLen < 0 || textLen > MAX_TEXT || pos + textLen + 1 > p.length) throw new Damaged(bad);
        String text;
        try { text = new String(p, pos, textLen, StandardCharsets.UTF_8); }
        catch (Exception e) { throw new Damaged(bad); }
        pos += textLen;
        int count = p[pos++] & 0xFF;
        if (count < 1 || count > MAX_MESSAGE_ATTACHMENTS) throw new Damaged(bad);
        String[] names = new String[count];
        byte[][] datas = new byte[count][];
        long total = 0;
        java.util.LinkedHashSet<String> used = new java.util.LinkedHashSet<>();
        for (int i = 0; i < count; i++) {
            if (pos + 1 > p.length) throw new Damaged(bad);
            int nameLen = p[pos++] & 0xFF;
            if (nameLen == 0 || pos + nameLen + 4 > p.length) throw new Damaged(bad);
            String raw;
            try { raw = new String(p, pos, nameLen, StandardCharsets.UTF_8); }
            catch (Exception e) { throw new Damaged(bad); }
            if (raw.indexOf('\0') >= 0) throw new Damaged(bad);
            pos += nameLen;
            int size = getInt(p, pos); pos += 4;
            total += size & 0xFFFFFFFFL;
            if (size < 0 || total > MAX_FILE || pos + size > p.length) throw new Damaged(bad);
            names[i] = uniqueName(safeFileName(raw), used);
            datas[i] = Arrays.copyOfRange(p, pos, pos + size);
            pos += size;
        }
        if (pos != p.length) throw new Damaged(bad);
        return new Object[]{text, names, datas};
    }

    private static String uniqueName(String name, java.util.Set<String> used) {
        if (used.add(name)) return name;
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int k = 2; ; k++) {
            String cand = stem + " (" + k + ")" + ext;
            if (used.add(cand)) return cand;
        }
    }

    /** A name safe to create on Android: no folders, no reserved/forbidden chars. */
    public static String safeFileName(String name) {
        if (name == null) name = "";
        name = name.replace('\\', '/');
        int slash = name.lastIndexOf('/');
        if (slash >= 0) name = name.substring(slash + 1);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean bad = c < 0x20 || "<>:\"/\\|?*".indexOf(c) >= 0;
            b.append(bad ? '_' : c);
        }
        name = b.toString().trim();
        while (name.endsWith(".") || name.endsWith(" ")) name = name.substring(0, name.length() - 1);
        if (name.isEmpty()) name = "file";
        return name;
    }

    /** Whole container as an armored block for copy/paste into a chat. */
    public static String toArmor(byte[] container) {
        String b64 = java.util.Base64.getEncoder().encodeToString(container);
        StringBuilder s = new StringBuilder();
        s.append(MSG_BEGIN).append('\n');
        for (int i = 0; i < b64.length(); i += 76) {
            s.append(b64, i, Math.min(i + 76, b64.length())).append('\n');
        }
        s.append(MSG_END);
        return s.toString();
    }

    /** Extract the container from pasted text: an armored block if present,
     *  otherwise plain Base64 of the whole container (spaces/newlines ignored). */
    public static byte[] fromText(String text) throws FssException {
        if (text == null) throw new FssException("No encrypted text found.");
        String body;
        int a = text.indexOf(MSG_BEGIN);
        if (a >= 0) {
            int b = text.indexOf(MSG_END, a);
            if (b < 0) throw new FssException("The encrypted block has no END line.");
            // a block quoted in an e-mail reply has '>' at the start of the lines
            body = text.substring(a + MSG_BEGIN.length(), b).replaceAll("(?m)^[\\s>]+", "");
        } else {
            body = text;
        }
        StringBuilder clean = new StringBuilder();
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (!Character.isWhitespace(c)) clean.append(c);
        }
        try {
            return java.util.Base64.getDecoder().decode(clean.toString());
        } catch (Exception e) {
            throw new FssException("No valid encrypted text found.");
        }
    }

    /** 'FSS3' if the data looks like an FSS3 container (raw or armored), else null. */
    public static boolean looksLikeFss3(byte[] data) {
        if (data == null) return false;
        if (data.length >= 4 && data[0] == 'F' && data[1] == 'S' && data[2] == 'S' && data[3] == '3') return true;
        String s = new String(data, StandardCharsets.US_ASCII);
        return s.contains(MSG_BEGIN);
    }

    private static void putInt(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24); b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8); b[off + 3] = (byte) v;
    }
    private static int getInt(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }
    private static byte[] concat(byte[]... parts) {
        int n = 0; for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n]; int o = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, o, p.length); o += p.length; }
        return out;
    }
}
