package org.qrvaultlink.mobile;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * On-device storage (noBackupFilesDir, excluded from every backup):
 *  db.fsd = the app key, wrapped by Android Keystore (moved behind the app lock when it is on).
 * Versions up to 0.3.2 also kept a private key (key.fsl, self.fsp) and contacts (contacts.fsc):
 * they are no longer used and are deleted at start.
 * Writes are atomic: temp file + fsync + rename (the old file is never deleted first).
 */
final class LocalStore {
    private static final String ALIAS = "fss_lite_device_wrap_v1";
    private static final byte[] WRAP_MAGIC = {'F', 'S', 'K', '1'};
    private static final byte[] WRAP_AAD = "FSS-LITE-KEYSTORE-1".getBytes(StandardCharsets.US_ASCII);

    private final File dir;
    private final File keyFile;
    private final File contactsFile;
    private final File selfFile;
    private final File dbFile;   // the app key, wrapped by Android Keystore
    private final File shareDir;

    LocalStore(Context c) {
        dir = c.getNoBackupFilesDir();
        keyFile = new File(dir, "key.fsl");
        contactsFile = new File(dir, "contacts.fsc");
        selfFile = new File(dir, "self.fsp");
        dbFile = new File(dir, "db.fsd");
        shareDir = new File(c.getCacheDir(), "share");
    }

    boolean hasContacts() {
        return contactsFile.isFile();
    }

    boolean hasDb() {
        return dbFile.isFile();
    }

    void saveDb(byte[] dbKey) throws Exception {
        writeAtomic(dbFile, deviceWrap(dbKey));
    }

    byte[] loadDb() throws Exception {
        byte[] d = deviceUnwrap(read(dbFile, 4096));
        if (d.length != 32) throw new IOException("bad db key");
        return d;
    }

    boolean deleteDb() {
        return !dbFile.exists() || dbFile.delete();
    }

    boolean hasKey() {
        return keyFile.isFile() || selfFile.isFile();
    }

    /** Private key, own public key and contacts of versions up to 0.3.2: no longer used, deleted. */
    boolean deleteLegacyKeysAndContacts() {
        boolean ok = true;
        for (String n : new String[]{"key.fsl", "key.fsl.tmp", "self.fsp", "self.fsp.tmp", "contacts.fsc", "contacts.fsc.tmp"}) {
            File f = new File(dir, n);
            if (f.exists() && !f.delete()) ok = false;
        }
        return ok;
    }

    File shareDir() {
        shareDir.mkdirs();
        return shareDir;
    }

    void clearShareDir() {
        File[] f = shareDir.listFiles();
        if (f != null) for (File x : f) x.delete();
    }

    /** Deletes the Keystore key first (crypto-erasure), then every file. Returns true if nothing is left. */
    boolean destroyAll() {
        boolean ok = true;
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS);
            ok = !ks.containsAlias(ALIAS);
        } catch (Exception e) {
            ok = false;
        }
        for (String n : new String[]{"key.fsl", "key.fsl.tmp", "contacts.fsc", "contacts.fsc.tmp", "self.fsp", "self.fsp.tmp", "db.fsd", "db.fsd.tmp"}) {
            File f = new File(dir, n);
            if (f.exists() && !f.delete()) ok = false;
        }
        clearShareDir();
        return ok;
    }

    // ------------------------------------------------------------- Keystore

    private SecretKey deviceKey(boolean create) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(ALIAS, null)).getSecretKey();
        }
        if (!create) throw new IllegalStateException("Device key missing");
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build());
        return g.generateKey();
    }

    private byte[] deviceWrap(byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, deviceKey(true));
        c.updateAAD(WRAP_AAD);
        byte[] ct = c.doFinal(plain);
        byte[] iv = c.getIV();
        return ByteBuffer.allocate(4 + 1 + iv.length + ct.length)
                .put(WRAP_MAGIC).put((byte) iv.length).put(iv).put(ct).array();
    }

    private byte[] deviceUnwrap(byte[] packed) throws Exception {
        if (packed.length < 5 + 12 + 16 || !Arrays.equals(Arrays.copyOf(packed, 4), WRAP_MAGIC)) {
            throw new IOException("bad wrap");
        }
        int ivLen = packed[4] & 0xff;
        if (ivLen < 12 || ivLen > 16) throw new IOException("bad wrap");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, deviceKey(false), new GCMParameterSpec(128, packed, 5, ivLen));
        c.updateAAD(WRAP_AAD);
        return c.doFinal(packed, 5 + ivLen, packed.length - 5 - ivLen);
    }

    // ---------------------------------------------------------------- files

    static void writeAtomic(File f, byte[] data) throws IOException {
        File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
        try (FileOutputStream o = new FileOutputStream(tmp)) {
            o.write(data);
            o.getFD().sync();
        }
        if (!tmp.renameTo(f)) {
            tmp.delete();
            throw new IOException("Could not save " + f.getName());
        }
    }

    static byte[] read(File f, int max) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return readLimited(in, max);
        }
    }

    static byte[] readLimited(InputStream in, int max) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n, total = 0;
        while ((n = in.read(b)) > 0) {
            total += n;
            if (total > max) throw new IOException("File is too large.");
            o.write(b, 0, n);
        }
        return o.toByteArray();
    }
}
