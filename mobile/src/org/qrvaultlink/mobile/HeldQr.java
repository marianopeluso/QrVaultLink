package org.qrvaultlink.mobile;

/**
 * The last encrypted content scanned with the camera, until it is opened, saved, copied or discarded. With
 * the encrypted sets not yet complete (QvCodec.Assembler) it is the only thing that survives the app lock:
 * always encrypted, in memory only and for a limited time. Nothing in the clear is ever kept. No Android
 * imports: testable on a desktop JVM.
 */
final class HeldQr {
    static final long KEEP_MS = 10 * 60 * 1000L;

    private QvCodec.Item item;
    private long scannedAt;

    /** now: a clock that also counts while the phone sleeps (elapsedRealtime). */
    void hold(QvCodec.Item it, long now) {
        item = it != null && "A".equals(it.alg) && "encrypted".equals(it.kind) ? it : null;
        scannedAt = now;
    }

    /** The content, or null when there is none or its time is over (it is then forgotten). */
    QvCodec.Item get(long now) {
        if (item != null && now - scannedAt >= KEEP_MS) item = null;
        return item;
    }

    /** Milliseconds left, 0 when there is nothing. */
    long left(long now) {
        return get(now) == null ? 0 : KEEP_MS - (now - scannedAt);
    }

    /** Opened, saved, copied or discarded. Another content is not touched. */
    void forget(QvCodec.Item it) {
        if (item == it) item = null;
    }

    void clear() {
        item = null;
    }
}
