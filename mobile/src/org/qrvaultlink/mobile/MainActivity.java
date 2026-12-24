package org.qrvaultlink.mobile;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.app.ProgressDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * QRVaultLink Mobile: encrypted QR codes, read and written in the same formats as QRVaultLink
 * desktop (single QR, animated QR with a fountain code; sets of several QR codes made by the
 * desktop are read). Forked from SonarLink Mobile / FSS Mobile (same app lock). Encryption is by
 * password only, in the FSS3 format of File Secure Suite 3 (Argon2id + AES-256-GCM): no keys,
 * no contacts.
 */
public class MainActivity extends Activity {
    private static final String VERSION = "0.5.1";
    private static final int RC_SAVE = 5, RC_CONFIRM = 6, RC_SCAN_DECODE = 11, RC_QR_IMAGE_DECODE = 12, RC_VIDEO_DECODE = 13,
            RC_PNG_REVEAL = 14, RC_OPEN_FSS3 = 15, RC_CREATE_FILE = 16;
    private static final int MAX_VIDEO_FRAMES = 3000;   // the desktop writes at most int(400 x 1.6) + 5 frames
    private static final long EXTERNAL_GRACE_MS = 3 * 60 * 1000L;   // file picker, share sheet, scanner
    private static final long CLIP_CLEAR_MS = 15 * 1000L;
    private static final int MAX_TEXT = 8 * 1024;
    private static final int MAX_FILE_QR = 100 * 1024;           // a file in Create QR (as the desktop)
    private static final int MAX_COPY = 150 * 1024;               // the Android clipboard refuses about 1 MB
    private static final int MAX_CONTAINER = 25 * 1024 * 1024;   // an encrypted file opened on the phone
    private static final int TAB_TEXT = 0, TAB_DECODE = 1;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private LocalStore store;
    private QuickUnlock quick;

    /** Unlocked session; null when locked. dbKey is the key kept behind the app lock. */
    private static final class Session {
        byte[] dbKey;
    }

    /** A decoded file: safe name and content. */
    static final class NamedFile {
        final String name;
        final byte[] data;
        NamedFile(String n, byte[] d) { name = n; data = d; }
    }

    private Session s;
    private int tab = TAB_TEXT;
    private LinearLayout content;
    private Intent pendingIncoming;
    private byte[] pendingSave;
    private ProgressDialog progress;
    private final List<AlertDialog> openDialogs = new ArrayList<>();

    // ---- Text (kept while the app is unlocked)
    private int textMode = 0;                 // 0 not encrypted, 1 password
    private String textDraft = "";
    private byte[] createFileData;            // file chosen in Create QR (null = text)
    private String createFileName;
    private boolean createFileKind;           // Create QR: false = a text, true = a file
    private EditText textField, pw1, pw2;
    private QvCodec.Content made;             // last QR created (null = editor shown)
    private String madeSingle;                // text of the single QR, or null
    private QvCodec.FountainEncoder madeEnc;  // animated QR, or null
    private String madeAlg, madeName;
    private ImageView animView;
    private TextView animInfo;
    private int animFps = 5;
    private boolean madeReadable;
    private long animSeq;
    private boolean animPaused, animRendering;

    // ---- Decode QR
    private final QvCodec.Assembler assembler = new QvCodec.Assembler(android.os.SystemClock::elapsedRealtime);
    /** Encrypted, scanned with the camera and not yet opened, saved, copied or discarded: kept 10 minutes, also locked. */
    private final HeldQr held = new HeldQr();
    private final Runnable heldExpired = this::dropExpired;
    private QvCodec.Item decoded;
    private String decodedText;
    private NamedFile decodedFile;
    private boolean decodedFromPng;   // the decoded content was hidden in a PNG picture
    private boolean decodedFromFile;  // it was opened from a file, so it is already saved
    private boolean decodedFromCamera;   // nothing else on the phone holds it
    private boolean decodedKept;      // saved as .fss3
    private boolean decodedCopied;    // copied as FSS3 text

    // clipboard auto-clear
    private String clipText;
    private long clipSetAt;
    private boolean clipChangedByOthers;
    private ClipboardManager.OnPrimaryClipChangedListener clipListener;

    private final Runnable autoLock = () -> lockOrUnload("Locked automatically.");
    private final Runnable idleLock = () -> {
        if (animating() || progress != null) { armIdle(); return; }   // never in the middle of a running job
        lockOrUnload("Locked after a period of inactivity.");
    };
    private boolean externalFlow;
    /** When the app went to the background, on a clock that keeps counting while the phone
     *  sleeps (elapsedRealtime), and the lock delay that applied then. The Handler timer alone
     *  is not enough: it stops while the phone is in deep sleep (screen off). */
    private long stoppedAt = -1, stoppedDelay = -1;   // we launched another app/screen on purpose
    private boolean backgrounded;   // the user left the app
    private boolean quickRunning;
    private Runnable authOk, authFail;
    private final Runnable clipClear = this::clearClipboardIfOurs;

    // ================================================================ lifecycle

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setStatusBarColor(paper());
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        store = new LocalStore(this);
        quick = new QuickUnlock(this);
        store.clearShareDir();
        pendingIncoming = getIntent();
        setIntent(new Intent());
        showGate();
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        if (s != null) {
            handleIncoming(i);
        } else {
            pendingIncoming = i;
            toast("Unlock to open the shared content.");
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        ui.removeCallbacks(autoLock);
        boolean wasAway = backgrounded;
        // Away longer than the lock delay (also while the phone slept): lock before showing anything.
        if (s != null && stoppedAt >= 0 && stoppedDelay >= 0 && appLockOn()
                && android.os.SystemClock.elapsedRealtime() - stoppedAt >= stoppedDelay) {
            lockOrUnload("Locked automatically.");
        }
        stoppedAt = stoppedDelay = -1;
        backgrounded = false;
        externalFlow = false;
        if (s != null) armIdle();
        if (s != null && tab == TAB_TEXT && madeEnc != null && animView != null) startAnimation();
        if (s != null && inLockSetup && !quickRunning) showLockSetup();   // back from Android security settings
    }

    @Override
    protected void onStop() {
        super.onStop();
        ui.removeCallbacks(idleLock);
        stopAnimation();
        if (!externalFlow) backgrounded = true;
        if (s != null && appLockOn()) {
            long delay = externalFlow ? Math.max(quick.lockDelay(), EXTERNAL_GRACE_MS) : quick.lockDelay();
            stoppedAt = android.os.SystemClock.elapsedRealtime();
            stoppedDelay = delay;
            if (delay <= 0) lockOrUnload(null); else ui.postDelayed(autoLock, delay);
        }
    }

    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        armIdle();
    }

    /** Restart the inactivity timer (touches, typing): the lock delay chosen in About. */
    private void armIdle() {
        ui.removeCallbacks(idleLock);
        if (s != null && appLockOn()) {
            ui.postDelayed(idleLock, quick.lockDelay());
        }
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacksAndMessages(null);
        if (clipText != null) clearClipboardIfOurs();
        wipeSession();
        held.clear();
        assembler.clear();
        ScanActivity.onNewPart = null;
        if (progress != null) progress.dismiss();
        worker.shutdownNow();
        super.onDestroy();
    }

    // ================================================================ gate

    /** App lock (fingerprint / PIN) turned on: the app key then lives only behind the screen lock. */
    private boolean appLockOn() {
        return quick.isEnabled() && quick.usable();
    }

    /**
     * No account and no key: the app opens with the phone's screen lock (fingerprint / face / PIN).
     * Data of earlier versions (private key, contacts) is no longer used and is deleted.
     */
    private void showGate() {
        backAction = null;
        if (store.hasKey() || store.hasContacts()) store.deleteLegacyKeysAndContacts();
        if (!quick.introSeen()) {
            showIntro(0, false);
        } else if (appLockOn()) {
            showLockScreen();        // the fingerprint / PIN prompt opens only when the user taps Unlock
        } else if (store.hasDb()) {
            openDirect();
        } else {
            openFresh();
        }
    }

    private void openDirect() {
        runBusy("Opening", () -> newSession(store.loadDb()), r -> startSession((Session) r), e -> openFresh());
    }

    private void openFresh() {
        runBusy("Preparing", () -> {
            byte[] db = new byte[32];
            new java.security.SecureRandom().nextBytes(db);
            store.saveDb(db);
            return newSession(db);
        }, r -> startSession((Session) r), this::error);
    }

    private void showLockScreen() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER);
        l.setBackgroundColor(navy());
        l.setPadding(dp(32), dp(32), dp(32), dp(32));
        TextView t = tv("QRVaultLink Mobile", 24, true, Color.WHITE);
        t.setGravity(Gravity.CENTER);
        l.addView(t);
        TextView ver = tv("Version " + VERSION, 12, false, Color.rgb(147, 197, 253));
        ver.setGravity(Gravity.CENTER);
        l.addView(ver);
        TextView msg = tv("Locked. Tap Unlock to continue.", 14, false, Color.rgb(147, 197, 253));
        msg.setGravity(Gravity.CENTER);
        msg.setPadding(0, dp(12), 0, dp(20));
        l.addView(msg);
        Button q = button("Unlock", true);
        q.setOnClickListener(v -> startPinEntry());
        l.addView(q, lpMatch());
        darkNext = true;
        setContentView(l);
    }

    /** The next screen is dark blue (lock screen): status bar to match. */
    private boolean darkNext;

    @Override
    public void setContentView(View v) {
        super.setContentView(v);
        getWindow().setStatusBarColor(darkNext ? navy() : paper());
        getWindow().getDecorView().setSystemUiVisibility(darkNext ? 0 : View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        darkNext = false;
    }

    // ================================================================ app lock with fingerprint / PIN

    /** Opens the app with the phone's screen lock. */
    private void startPinEntry() {
        if (quickRunning || s != null || !appLockOn()) return;
        quickRunning = true;
        authenticate("Open QRVaultLink Mobile", () -> runBusy("Opening", () -> {
            byte[] raw = quick.load();
            try {
                return newSession(Arrays.copyOf(raw, 32));
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        }, r -> {
            quickRunning = false;
            startSession((Session) r);
        }, e -> {
            quickRunning = false;
            if (e instanceof KeyPermanentlyInvalidatedException || e.getCause() instanceof KeyPermanentlyInvalidatedException) {
                quick.disable();
                alert("App lock", "The screen lock of the phone has changed. Create the app lock again.");
                openFresh();
            } else {
                alert("Could not unlock", "Try again.");
            }
        }), () -> quickRunning = false);
    }

    /** Ask Android to confirm the user with fingerprint/face/screen lock. */
    private void authenticate(String title, Runnable ok, Runnable fail) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                SystemAuth30.authenticate(this, title, ok, fail);
            } else {
                KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
                Intent i = km == null ? null : km.createConfirmDeviceCredentialIntent(title, "Confirm with your screen lock");
                if (i == null) {
                    fail.run();
                    return;
                }
                authOk = ok;
                authFail = fail;
                externalFlow = true;
                startActivityForResult(i, RC_CONFIRM);
            }
        } catch (Exception e) {
            authOk = authFail = null;
            fail.run();
        }
    }

    /** Turn on the app lock: the app key is moved behind the phone's screen lock. */
    private void setupPinEntry() {
        if (s == null) return;
        if (!quick.deviceSecure()) {
            alert("Screen lock needed", "Set a screen lock in the Android settings first.");
            return;
        }
        try {
            quick.createKey();
        } catch (Exception e) {
            alert("Not available", "This phone cannot create the app lock.");
            return;
        }
        final byte[] db = Arrays.copyOf(s.dbKey, 32);
        authenticate("Use your screen lock for QRVaultLink", () -> runBusy("Saving", () -> {
            try {
                quick.store(db);
                store.deleteDb();
                return Boolean.TRUE;
            } finally {
                Arrays.fill(db, (byte) 0);
            }
        }, x -> {
            toast("The app lock is on.");
            quick.setLockOffered(true);
            if (inLockSetup) {
                inLockSetup = false;
                showShell();
                afterSessionShown();
            }
        }, e -> {
            quick.disable();
            error(e);
        }), () -> {
            Arrays.fill(db, (byte) 0);
            quick.disable();
            toast("The app lock was not turned on.");
        });
    }

    private boolean inLockSetup;

    /** First start: protect the app with the phone's fingerprint / face / PIN. */
    private void showLockSetup() {
        inLockSetup = true;
        backAction = null;
        LinearLayout box = page();
        box.addView(space(36));
        TextView mark = tv("\uD83D\uDD12", 40, true, accent());
        mark.setGravity(Gravity.CENTER);
        box.addView(mark);
        TextView t = tv("Protect QRVaultLink", 26, true, navy());
        t.setGravity(Gravity.CENTER);
        box.addView(t);
        TextView sub = tv("Create the app lock to continue. QRVaultLink will open only with your fingerprint, face or "
                + "phone PIN.", 15, false, muted());
        sub.setGravity(Gravity.CENTER);
        sub.setPadding(dp(8), dp(8), dp(8), dp(16));
        box.addView(sub);
        if (quick.deviceSecure()) {
            Button on = button("\uD83D\uDD13  Create the app lock", true);
            on.setTextSize(16);
            on.setMinHeight(dp(60));
            on.setOnClickListener(v -> setupPinEntry());
            box.addView(on, lpMatch());
        } else {
            box.addView(warning("This phone has no screen lock. Set one in the Android settings, then come back here."));
            Button set = button("Open Android settings", true);
            set.setOnClickListener(v -> {
                try {
                    externalFlow = true;
                    startActivity(new Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS));
                } catch (ActivityNotFoundException e) {
                    toast("Open Settings and then Security on the phone.");
                }
            });
            box.addView(set, lpMatch());
            Button again = button("Continue", false);
            again.setOnClickListener(v -> showLockSetup());
            box.addView(again, lpMatch());
        }
        box.addView(note("The lock is required. If you change the screen lock of the phone, the app asks you to create it"
                + " again."));
        setContentView(scroll(box));
    }

    /** Timers and "leaving the app": lock the app. */
    private void lockOrUnload(String msg) {
        if (s == null) return;
        if (appLockOn()) lock(msg);
    }


    private void startSession(Session n) {
        s = n;
        armIdle();
        tab = TAB_TEXT;
        if (!appLockOn()) {
            showLockSetup();        // the app lock (fingerprint / PIN) is required: the app must stay private
            return;
        }
        showShell();
        afterSessionShown();
    }

    private void afterSessionShown() {
        if (s == null) return;
        Intent i = pendingIncoming;
        pendingIncoming = null;
        ui.removeCallbacks(heldExpired);
        assembler.keepEncrypted(HeldQr.KEEP_MS);
        if (i != null) {
            handleIncoming(i);
            return;
        }
        QvCodec.Item waiting = held.get(clock());
        if (waiting != null) {
            setDecoded(waiting);
            decodedFromCamera = decoded != null;
        } else if (assembler.pending() != null) {       // a set or an animated QR to continue
            tab = TAB_DECODE;
            showShell();
        }
    }

    private static long clock() {
        return android.os.SystemClock.elapsedRealtime();
    }

    /** While the app is locked: forgets what is over 10 minutes old, and comes back for the rest. */
    private void dropExpired() {
        ui.removeCallbacks(heldExpired);
        if (s != null) return;
        long left = Math.max(held.left(clock()), assembler.keepEncrypted(HeldQr.KEEP_MS));
        if (left > 0) ui.postDelayed(heldExpired, left);      // and checked again when the app is unlocked
    }

    /** The camera is reading new parts: the lock timer starts again, as with a touch. */
    private void scanProgress() {
        if (s == null || stoppedAt < 0 || stoppedDelay <= 0) return;
        ui.removeCallbacks(autoLock);
        stoppedAt = clock();
        ui.postDelayed(autoLock, stoppedDelay);
    }

    private void lock(String msg) {
        for (AlertDialog d : new ArrayList<>(openDialogs)) {
            try { d.dismiss(); } catch (Exception ignored) { }
        }
        openDialogs.clear();
        ui.removeCallbacks(idleLock);
        ui.removeCallbacks(autoLock);
        clearClipboardIfOurs();
        wipeSession();
        dropExpired();
        store.clearShareDir();
        showGate();
        if (msg != null) toast(msg);
    }

    private void wipeSession() {
        stopAnimation();
        if (s != null && s.dbKey != null) Arrays.fill(s.dbKey, (byte) 0);
        s = null;
        inLockSetup = false;
        textMode = 0;
        textDraft = "";
        createFileKind = false;
        clearCreateFile();
        made = null;
        madeSingle = null;
        madeEnc = null;
        animView = null;
        clearDecoded();
        clearPaste();
        assembler.keepEncrypted(HeldQr.KEEP_MS);
        pendingSave = null;
        afterSave = null;
    }

    private Session newSession(byte[] db) {
        Session n = new Session();
        n.dbKey = db;
        return n;
    }

    private void dismissDialogs() {
        for (AlertDialog d : new ArrayList<>(openDialogs)) {
            try { d.dismiss(); } catch (Exception ignored) { }
        }
        openDialogs.clear();
    }

    /** RESET APP: the app starts again as new. Nothing else exists to delete: no data is ever saved. */
    private void resetApp() {
        LinearLayout b = dialogBox();
        b.addView(tv("The app starts again as new and removes the app lock. QRVaultLink never saves texts, QR codes, "
                + "files or passwords. Files you saved on the phone are not deleted.", 14, false, ink()));
        final EditText x = textField(b, "Type RESET", false);
        dialog("RESET APP", b, "Reset", () -> {
            if (!"RESET".equals(x.getText().toString().trim().toUpperCase(Locale.ROOT))) {
                toast("The confirmation is not correct.");
                return;
            }
            dismissDialogs();
            ui.removeCallbacks(idleLock);
            ui.removeCallbacks(autoLock);
            clearClipboardIfOurs();
            boolean ok = store.destroyAll() & quick.wipeAll();
            wipeSession();
            held.clear();
            assembler.clear();
            store.clearShareDir();
            backAction = null;
            showGate();
            if (!ok) alert("Warning", "The reset is not complete. Reinstall the app.");
            else toast("The app was reset.");
        });
    }

    // ================================================================ shell

    private void showShell() {
        LinearLayout all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        all.setBackgroundColor(paper());

        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(18), dp(10), dp(10), dp(4));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        LinearLayout nameRow = new LinearLayout(this);
        nameRow.setOrientation(LinearLayout.HORIZONTAL);
        nameRow.setBaselineAligned(true);
        TextView appName = tv("QRVaultLink", 21, true, navy());
        nameRow.addView(appName);
        TextView ver = tv("  v" + VERSION, 12, false, muted());
        nameRow.addView(ver);
        fitTitle(nameRow, appName, ver);
        titles.addView(nameRow);
        titles.addView(tv("QR text and files", 12, false, muted()));
        bar.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button aboutB = headerButton("About");
        aboutB.setOnClickListener(v -> showAbout());
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        alp.setMargins(dp(6), 0, dp(6), 0);
        bar.addView(aboutB, alp);
        if (appLockOn()) {
            Button lockB = headerButton("Lock");
            lockB.setOnClickListener(v -> lock("Locked."));
            bar.addView(lockB);
        }
        all.addView(bar);

        LinearLayout tabs = new LinearLayout(this);
        tabs.setPadding(dp(10), dp(4), dp(10), dp(6));
        String[] names = {"Create QR", "Decode QR"};
        for (int i = 0; i < names.length; i++) {
            final int id = i;
            Button t = new Button(this);
            t.setText(names[i]);
            t.setAllCaps(false);
            t.setTextSize(13);
            t.setPadding(dp(2), 0, dp(2), 0);
            t.setMaxLines(1);
            t.setAutoSizeTextTypeUniformWithConfiguration(9, 13, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
            t.setTextColor(i == tab ? Color.WHITE : navy());
            t.setBackground(round(i == tab ? accent() : Color.WHITE, 14, i == tab ? 0 : border()));
            t.setStateListAnimator(null);
            t.setOnClickListener(v -> switchTab(id));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(42), 1f);
            lp.setMargins(dp(3), 0, dp(3), 0);
            tabs.addView(t, lp);
        }
        all.addView(tabs);

        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(18), dp(8), dp(18), dp(30));
        all.addView(scroll(content), new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(all);
        render();
    }

    private void switchTab(int id) {
        captureFields();
        if (id != TAB_TEXT) stopAnimation();
        tab = id;
        showShell();
    }

    private void captureFields() {
        if (textField != null && made == null) textDraft = textField.getText().toString();
    }

    private void render() {
        ui.removeCallbacks(animTick);
        textField = pw1 = pw2 = null;
        animView = null;
        animInfo = null;
        content.removeAllViews();
        if (tab == TAB_TEXT) renderText();
        else renderDecode();
    }

    // ================================================================ camera

    private static final int PERM_CAMERA = 101;
    private boolean cameraForDecode;

    /** Live in-app scanner for Decode QR: parts already read are kept between scans. */
    private void startDecodeCamera() {
        cameraForDecode = true;
        openScanner();
    }

    private void openScanner() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            externalFlow = true;   // the permission dialog may pause the app
            requestPermissions(new String[]{Manifest.permission.CAMERA}, PERM_CAMERA);
            return;
        }
        try {
            externalFlow = true;
            Intent i = new Intent(this, ScanActivity.class);
            if (cameraForDecode) {
                ScanActivity.assembler = assembler;
                ScanActivity.onNewPart = this::scanProgress;
                ScanActivity.result = null;
                i.putExtra(ScanActivity.EXTRA_MODE, "decode");
            }
            startActivityForResult(i, RC_SCAN_DECODE);
        } catch (ActivityNotFoundException e) {
            toast("The camera could not be opened.");
        }
    }

    @Override
    public void onRequestPermissionsResult(int rc, String[] perms, int[] res) {
        super.onRequestPermissionsResult(rc, perms, res);
        if (rc != PERM_CAMERA || s == null) return;
        if (res.length > 0 && res[0] == PackageManager.PERMISSION_GRANTED) {
            openScanner();
        } else {
            alert("Camera not allowed", "You can still read QR codes from pictures and videos. To use the camera, allow it in the "
                    + "Android settings of the app.");
        }
    }


    // ================================================================ Text

    private static final String[] MODE_TITLES = {"Not encrypted", "Password 🔒"};
    private static final int[] FPS = {3, 5, 8};

    private void renderText() {
        if (made != null) {
            renderMade();
            return;
        }
        header("Create QR", "Turn a text or a small file into a QR code, with or without a password.");
        content.addView(label("What to encode"));
        LinearLayout pickRow = row();
        Button tText = button("📝  A text", !createFileKind);
        Button tFile = button("📎  A file", createFileKind);
        tText.setOnClickListener(v -> { if (createFileKind) { captureFields(); createFileKind = false; showShell(); } });
        tFile.setOnClickListener(v -> { if (!createFileKind) { captureFields(); createFileKind = true; showShell(); } });
        pickRow.addView(tText, weight());
        pickRow.addView(tFile, weight());
        content.addView(pickRow);
        final boolean fileMode = createFileKind;
        if (fileMode) {
            content.addView(label("File"));
            if (createFileData == null) {
                Button pick = button("Choose a file…", false);
                pick.setOnClickListener(v -> openDocument(RC_CREATE_FILE, "*/*"));
                content.addView(pick, lpMatch());
                content.addView(note("Up to 100 KB. A small file becomes one QR code, a larger one becomes an animated QR."));
            } else {
                TextView f = tv(createFileName + "  (" + human(createFileData.length) + ")", 15, true, ink());
                f.setTextDirection(View.TEXT_DIRECTION_LTR);
                content.addView(f);
                content.addView(note(createFileData.length <= QvCodec.SINGLE_CHUNK
                        ? "The file is small and may fit in one QR code."
                        : "This file becomes an animated QR of about " + Math.max(1, Math.round(QvCodec.videoFrames(
                        (createFileData.length + QvCodec.ANIM_BLOCK - 1) / QvCodec.ANIM_BLOCK) / (double) QvCodec.VIDEO_FPS))
                        + " seconds."));
                LinearLayout fr = row();
                Button other = button("Choose another…", false);
                other.setOnClickListener(v -> openDocument(RC_CREATE_FILE, "*/*"));
                Button remove = button("Clear", false);
                remove.setOnClickListener(v -> { clearCreateFile(); showShell(); });
                fr.addView(other, weight());
                fr.addView(remove, weight());
                content.addView(fr, lpMatchTop(6));
            }
        } else {
            content.addView(label("Text"));
            textField = textField(content, "Type or paste a text", true);
            textField.setText(textDraft);
            final TextView count = note("");
            LinearLayout cr = row();
            cr.setGravity(Gravity.CENTER_VERTICAL);
            cr.addView(count, weight());
            Button clearText = smallButton("Clear");
            clearText.setOnClickListener(v -> textField.setText(""));
            cr.addView(clearText);
            content.addView(cr);
            Runnable upd = () -> {
                int n = textField.getText().toString().getBytes(StandardCharsets.UTF_8).length;
                count.setText(n + " bytes" + (n > MAX_TEXT ? ", over the limit of 8 KB" : ""));
                count.setTextColor(n > MAX_TEXT ? danger() : muted());
            };
            upd.run();
            textField.addTextChangedListener(new TextWatcher() {
                @Override public void beforeTextChanged(CharSequence c, int a, int b, int d) { }
                @Override public void onTextChanged(CharSequence c, int a, int b, int d) { upd.run(); }
                @Override public void afterTextChanged(Editable x) { }
            });
        }

        content.addView(label("Encryption"));
        RadioGroup rg = new RadioGroup(this);
        for (int i = 0; i < MODE_TITLES.length; i++) {
            RadioButton rb = new RadioButton(this);
            rb.setId(1000 + i);
            rb.setText(MODE_TITLES[i]);
            rb.setTextColor(ink());
            rb.setTextSize(15);
            rg.addView(rb);
        }
        rg.check(1000 + textMode);
        rg.setOnCheckedChangeListener((g, id) -> {
            captureFields();
            textMode = id - 1000;
            showShell();
        });
        content.addView(rg);

        if (textMode == 0) {
            content.addView(warning("Anyone who sees or photographs this code can read it."));
        } else {
            pw1 = passwordChooser(content, "Password");
            content.addView(note("The receiver needs the same password. Never send it together with the QR code. If you lose it, "
                    + "the content cannot be recovered."));
        }
        Button create = button("Create QR", true);
        create.setOnClickListener(v -> {
            if (!createFileKind) createTextQr();
            else if (createFileData == null) toast("Choose a file first.");
            else createFileQr();
        });
        content.addView(create, lpMatchTop(10));
        addClearAll("Clears the text, the file and the password on this page. Saved files are not deleted.", () -> {
            if (textField != null) textField.setText("");
            textDraft = "";
            clearCreateFile();
            if (pw1 != null) pw1.setText("");
        });
    }

    private void createTextQr() {
        final String text = textField.getText().toString();
        textDraft = text;
        final byte[] data = text.getBytes(StandardCharsets.UTF_8);
        if (data.length == 0) {
            toast("Enter a text first.");
            return;
        }
        if (data.length > MAX_TEXT) {
            alert("Text too long", "The text is " + human(data.length) + ". The limit is 8 KB.");
            return;
        }
        if (text.contains("PRIVATE KEY-----") && !protectedPrivatePem(text)) {
            alert("Private key", "This private key has no password of its own. Protect it with a password in File Secure Suite, "
                    + "then try again.");
            return;
        }
        byte[] ready = readyFss3(text);
        if (ready != null) {
            // Already encrypted with a password (File Secure Suite 3, FSS3 Mobile, SonarLink): carried as it is.
            makeQr(QvCodec.encryptedContent("A", ready), "message");
            toast("This content was already encrypted in FSS3. It opens with its own password.");
            return;
        }
        if (textMode == 0) {
            // Short: one ordinary QR with the plain text, read by any phone. Longer: QRVaultLink format.
            if (data.length <= QvCodec.SINGLE_READABLE) showMade(null, text, null, "N", "message");
            else makeQr(QvCodec.plainContent(false, "", data), "message");
            return;
        }
        final char[] a = chars(pw1);
        String problem = QvCodec.passwordProblem(a);
        if (problem != null) {
            Arrays.fill(a, '\0');
            toast(problem);
            return;
        }
        pw1.setText("");
        runBusy("Encrypting", () -> {
            try {
                return QvCodec.encryptedContent("A", Fss3.encryptWithPassword(data, Fss3.CONTENT_TEXT, new String(a)));
            } finally {
                Arrays.fill(a, '\0');
            }
        }, r -> makeQr((QvCodec.Content) r, "message"), this::error);
    }

    private void clearCreateFile() {
        if (createFileData != null) Arrays.fill(createFileData, (byte) 0);
        createFileData = null;
        createFileName = null;
    }

    /** A file chosen in Create QR: read off the main thread, at most 100 KB as on the desktop. */
    private void loadCreateFile(final Uri u) {
        final String name = QvCodec.safeFileName(uriName(u));
        long known = uriSize(u);
        if (known > MAX_FILE_QR) {
            alert("File too large", "The file is " + human((int) Math.min(known, Integer.MAX_VALUE)) + ". The limit is 100 KB. Encrypt larger "
                    + "files with File Secure Suite 3 or FSS3 Mobile and send the .fss3 file.");
            return;
        }
        runBusy("Reading", () -> {
            try (InputStream in = open(u)) {
                return LocalStore.readLimited(in, MAX_FILE_QR);
            } catch (java.io.IOException e) {
                throw new Fss3.FssException("The file could not be read or exceeds the limit of 100 KB.");
            }
        }, r -> {
            byte[] b = (byte[]) r;
            if (b.length == 0) {
                alert("Empty file", "The file is empty.");
                return;
            }
            try {
                QvCodec.ensureNotExecutable(name, b);
            } catch (QvCodec.QvException e) {
                Arrays.fill(b, (byte) 0);
                alert("File not allowed", e.getMessage());
                return;
            }
            clearCreateFile();
            createFileData = b;
            createFileName = name;
            createFileKind = true;
            tab = TAB_TEXT;
            showShell();
        }, this::error);
    }

    private void createFileQr() {
        final byte[] data = createFileData;
        final String name = createFileName;
        if (data == null) return;
        String latin = new String(data, StandardCharsets.ISO_8859_1);
        if (latin.contains("PRIVATE KEY-----") && !protectedPrivatePem(latin)) {
            alert("Private key", "This private key has no password of its own. Protect it with a password in File Secure Suite, "
                    + "then try again.");
            return;
        }
        if (textMode == 0) {
            runBusy("Preparing", () -> QvCodec.plainContent(true, name, data),
                    r -> makeQr((QvCodec.Content) r, name), this::error);
            return;
        }
        final char[] a = chars(pw1);
        String problem = QvCodec.passwordProblem(a);
        if (problem != null) {
            Arrays.fill(a, '\0');
            toast(problem);
            return;
        }
        pw1.setText("");
        runBusy("Encrypting", () -> {
            try {
                return QvCodec.encryptedContent("A", Fss3.encryptWithPassword(Fss3.packFile(name, data),
                        Fss3.CONTENT_FILE, new String(a)));
            } finally {
                Arrays.fill(a, '\0');
            }
        }, r -> makeQr((QvCodec.Content) r, name), this::error);
    }

    /** The text is only an FSS3 block (or its Base64) encrypted with a password, text or file: its container. */
    static byte[] readyFss3(String text) {
        String t = text.trim();
        boolean block = t.startsWith(Fss3.MSG_BEGIN) && t.endsWith(Fss3.MSG_END);
        boolean b64 = t.startsWith("RlNTM") && !t.contains(" ") && !t.contains("\n");
        if (!block && !b64) return null;
        byte[] c = containerFromText(t);
        if (c == null || c.length < 75 || c[0] != 'F' || c[1] != 'S' || c[2] != 'S' || c[3] != '3' || c[5] != 1
                || (c[7] != Fss3.CONTENT_TEXT && c[7] != Fss3.CONTENT_FILE)) return null;
        return c;
    }

    /** One QR when it fits, otherwise an animated QR. Never a set of several QR codes. */
    private void makeQr(QvCodec.Content c, String stem) {
        String single = QvCodec.singlePart(c);
        if (single != null) {
            showMade(c, single, null, c.alg, stem);
            return;
        }
        try {
            showMade(c, null, new QvCodec.FountainEncoder(c), c.alg, stem);
        } catch (Exception e) {
            error(e);
        }
    }

    private void showMade(QvCodec.Content c, String single, QvCodec.FountainEncoder enc, String alg, String stem) {
        stopAnimation();
        madeReadable = c == null;   // plain text QR, no QRVaultLink header
        made = c == null ? QvCodec.plainContent(false, "", new byte[0]) : c;
        madeSingle = single;
        madeEnc = enc;
        madeAlg = alg;
        madeName = QvCodec.fileStem(stem) + "_" + QvCodec.suffix(alg) + "_" + QvCodec.timestamp();
        animSeq = 0;
        animPaused = false;
        tab = TAB_TEXT;
        showShell();
    }

    private void renderMade() {
        boolean anim = madeEnc != null;
        header(anim ? "Animated QR" : "QR code", anim
                ? "Keep the animation running until the receiver has read it all. Missed frames do not matter."
                : "Show it to the receiver or share the picture.");
        content.addView(madeReadable ? note("Any phone can read this code.")
                : warning("The receiver needs QRVaultLink on a phone or a computer."));
        animView = new ImageView(this);
        animView.setAdjustViewBounds(true);
        animView.setBackgroundColor(Color.WHITE);
        animView.setContentDescription("QR code");
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        content.addView(animView, lp);
        animInfo = tv("", 15, true, navy());
        animInfo.setGravity(Gravity.CENTER);
        content.addView(animInfo);
        if (anim) {
            LinearLayout r = row();
            final Spinner speed = new Spinner(this);
            List<String> labels = new ArrayList<>();
            int sel = 1;
            for (int i = 0; i < FPS.length; i++) {
                labels.add(FPS[i] + " frames/s");
                if (FPS[i] == animFps) sel = i;
            }
            ArrayAdapter<String> a = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, labels);
            a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
            speed.setAdapter(a);
            speed.setSelection(sel);
            speed.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
                @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) { animFps = FPS[pos]; }
                @Override public void onNothingSelected(AdapterView<?> p) { }
            });
            final Button pause = smallButton(animPaused ? "Resume" : "Pause");
            pause.setOnClickListener(v -> {
                animPaused = !animPaused;
                pause.setText(animPaused ? "Resume" : "Pause");
                if (!animPaused) startAnimation();
            });
            r.addView(speed, weight());
            r.addView(pause, weight());
            content.addView(r);
            startAnimation();
        } else {
            final ImageView iv = animView;
            final String text = madeSingle;
            animInfo.setText("1/1");
            worker.submit(() -> {
                try {
                    final Bitmap bm = Qr.bitmap(Qr.matrix(text), 1000);
                    ui.post(() -> iv.setImageBitmap(bm));
                } catch (Exception e) {
                    ui.post(() -> animInfo.setText("The QR code could not be created."));
                }
            });
        }
        LinearLayout r2 = row();
        Button save = button(anim ? "Save video…" : "Save picture…", false);
        save.setOnClickListener(v -> saveMade());
        Button share = button(anim ? "Share video…" : "Share picture…", false);
        share.setOnClickListener(v -> shareMade());
        r2.addView(save, weight());
        r2.addView(share, weight());
        content.addView(r2);
        content.addView(note(anim ? "Send the video as a document. Chat apps compress videos and can make the code unreadable."
                : "Send the picture as a document. Chat apps compress photos and can make the code unreadable."));
        Button again = button("Create another", true);
        again.setOnClickListener(v -> {
            stopAnimation();
            made = null;
            madeSingle = null;
            madeEnc = null;
            textDraft = "";
            clearCreateFile();
            showShell();
        });
        content.addView(again, lpMatchTop(8));
    }

    private void startAnimation() {
        ui.removeCallbacks(animTick);
        if (madeEnc == null || animView == null || animPaused) return;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        ui.post(animTick);
        armIdle();
    }

    private void stopAnimation() {
        ui.removeCallbacks(animTick);
        animRendering = false;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }

    private boolean animating() {
        return madeEnc != null && animView != null && !animPaused && tab == TAB_TEXT;
    }

    private final Runnable animTick = new Runnable() {
        @Override public void run() {
            if (madeEnc == null || animView == null || animPaused || s == null) return;
            ui.postDelayed(this, 1000 / Math.max(1, animFps));
            if (animRendering) return;                       // a slow phone skips a frame, never queues them
            animRendering = true;
            final QvCodec.FountainEncoder enc = madeEnc;
            final long seq = animSeq++;
            final ImageView iv = animView;
            worker.submit(() -> {
                Bitmap bm = null;
                try {
                    bm = Qr.bitmap(Qr.matrix(enc.frame(seq)), 700);
                } catch (Exception ignored) {
                    // skip this frame
                }
                final Bitmap fb = bm;
                ui.post(() -> {
                    animRendering = false;
                    if (fb != null && iv == animView && enc == madeEnc) {
                        iv.setImageBitmap(fb);
                        int need = QvCodec.framesNeeded(enc.k);
                        animInfo.setText("Frame " + (seq + 1) + ", about " + Math.max(1, need / Math.max(1, animFps))
                                + " s needed" + (seq + 1 >= need ? ", first round complete" : ""));
                    }
                });
            });
        }
    };

    /** File for Save / Share, written to the private share folder (emptied when the app locks). */
    private File writeMade() throws Exception {
        if (madeEnc != null) {
            File f = new File(store.shareDir(), madeName + "_animated.mp4");
            QvVideo.write(madeEnc, QvCodec.videoFrames(madeEnc.k), f, null);
            return f;
        }
        Bitmap bm = Qr.bitmap(Qr.matrix(madeSingle), 1000);
        File f = new File(store.shareDir(), madeName + ".png");
        try (java.io.FileOutputStream o = new java.io.FileOutputStream(f)) {
            bm.compress(Bitmap.CompressFormat.PNG, 100, o);
        }
        return f;
    }

    private void saveMade() {
        final boolean anim = madeEnc != null;
        runBusy(anim ? "Creating the video" : "Preparing the picture", () -> {
            File f = writeMade();
            try (InputStream in = new java.io.FileInputStream(f)) {
                return new Object[]{LocalStore.readLimited(in, 64 * 1024 * 1024), f.getName()};
            }
        }, r -> {
            Object[] o = (Object[]) r;
            saveDocument((byte[]) o[0], (String) o[1], anim ? "video/mp4" : "image/png");
        }, this::error);
    }

    private void shareMade() {
        final boolean anim = madeEnc != null;
        runBusy(anim ? "Creating the video" : "Preparing the picture", this::writeMade, r -> {
            Uri u = ShareProvider.uriFor((File) r);
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType(anim ? "video/mp4" : "image/png");
            i.putExtra(Intent.EXTRA_STREAM, u);
            i.setClipData(ClipData.newRawUri("", u));
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            externalFlow = true;
            startActivity(Intent.createChooser(i, anim ? "Share the animated QR (video)" : "Share the QR picture"));
        }, this::error);
    }

    /** Last button of a page, in full width and with what it clears below, as in FSS3 Mobile. */
    private void addClearAll(String what, Runnable clear) {
        Button all = button("Clear all", false);
        all.setOnClickListener(v -> {
            clear.run();
            showShell();
            toast("Page cleared.");
        });
        content.addView(all, lpMatchTop(14));
        content.addView(note(what));
    }

    // ================================================================ Decode QR

    private String pasteDraft = "";          // kept when the pasted text cannot be opened
    private boolean pasteIncomplete;
    private String pasteProblem;

    private void renderDecode() {
        if (decoded != null) {               // second step: the password when there is one, then only the content
            header("Decode QR", "Reading complete.");
            renderDecoded();
            return;
        }
        header("Decode QR", "Read QR codes with the camera, from pictures and videos, or from their text.");
        Button cam = actionButton("📷  Scan with the camera", "A QR code, a set of QR codes or an animated QR");
        cam.setOnClickListener(v -> startDecodeCamera());
        content.addView(cam, lpMatchTop(4));

        QvCodec.Event p = assembler.pending();
        if (p != null) {
            LinearLayout box = new LinearLayout(this);
            box.setOrientation(LinearLayout.VERTICAL);
            box.setBackground(round(soft(), 14, accent()));
            box.setPadding(dp(12), dp(10), dp(12), dp(10));
            box.addView(tv(p.fountain ? "Animated QR not complete" : "Set not complete", 15, true, accent()));
            ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            bar.setMax(p.total);
            bar.setProgress(p.have);
            box.addView(bar, lpMatch());
            box.addView(tv(progressText(p), 14, false, ink()));
            Button reset = smallButton("Clear");
            reset.setOnClickListener(v -> { assembler.clear(); showShell(); });
            box.addView(reset, lpMatchTop(6));
            content.addView(box, lpMatchTop(6));
        }

        Button img = actionButton("🖼  QR pictures", "One picture, or all the pictures of a set together");
        img.setOnClickListener(v -> openDocument(RC_QR_IMAGE_DECODE, "*/*"));   // chats may lose the image type
        content.addView(img, lpMatchTop(6));
        Button vid = actionButton("🎞  Animated QR video", "An MP4 video saved by QRVaultLink");
        vid.setOnClickListener(v -> openDocument(RC_VIDEO_DECODE, "video/*"));
        content.addView(vid, lpMatchTop(6));

        Button png = actionButton("🔍  Reveal PNG", "A message or a file hidden in a picture");
        png.setOnClickListener(v -> openDocument(RC_PNG_REVEAL, "*/*"));
        content.addView(png, lpMatchTop(6));
        content.addView(note(PNG_DISCLAIMER));
        Button opn = actionButton("🔓  Open an .fss3 file", "A file or a message encrypted with a password");
        opn.setOnClickListener(v -> openDocument(RC_OPEN_FSS3, "*/*"));
        content.addView(opn, lpMatchTop(6));
        content.addView(note(CHAT_FILES_NOTE));

        LinearLayout pasteBox = new LinearLayout(this);
        pasteBox.setOrientation(LinearLayout.VERTICAL);
        pasteBox.setBackground(round(Color.WHITE, 16, border()));
        pasteBox.setPadding(dp(14), dp(12), dp(14), dp(12));
        pasteBox.addView(tv("📋  Text of a QR code", 16, true, navy()));
        pasteBox.addView(note("Paste the text of a QR code read with another app. FSS3 messages and SonarLink packets "
                + "also open here."));
        final EditText pasted = textField(pasteBox, "Paste the text here", true);
        pasted.setText(pasteDraft);
        if (pasteProblem != null) pasteBox.addView(warning(pasteProblem));
        LinearLayout pr = row();
        Button clearBtn = button("Clear", false);
        clearBtn.setOnClickListener(v -> { clearPaste(); showShell(); });
        Button pasteBtn = button("Paste", false);
        pasteBtn.setOnClickListener(v -> {
            String c = clipboardText();
            String before = pasteIncomplete ? pasted.getText().toString() : "";   // next code of the same set
            openPasted(before.trim().isEmpty() ? c : before + "\n" + c);
        });
        Button openBtn = button("Read text", true);
        openBtn.setOnClickListener(v -> openPasted(pasted.getText().toString()));
        pr.addView(clearBtn, weight());
        pr.addView(pasteBtn, weight());
        pr.addView(openBtn, weight());
        pasteBox.addView(pr, lpMatchTop(6));
        content.addView(pasteBox, lpMatchTop(6));
    }

    private void clearPaste() {
        pasteDraft = "";
        pasteProblem = null;
        pasteIncomplete = false;
    }

    /** The pasted text: opened at once, or kept in the box with the reason. */
    private void openPasted(String t) {
        clearPaste();
        if (t.trim().isEmpty()) {
            toast("Paste a text first.");
            return;
        }
        Object[] p = parseText(t);
        String why = (String) p[2];
        if (why == null && p[1] == null && p[3] == null) {
            why = t.contains("-----BEGIN FSS3 PUBLIC KEY-----") ? QvCodec.PUBLIC_KEY_MESSAGE
                    : t.contains(Fss3.MSG_BEGIN) ? "The FSS3 message is incomplete or damaged. Copy it again, including the END line."
                    : "This text does not contain anything to decode.";
        }
        if (why == null && (p[3] != null || ((Eco.Result) p[1]).container != null)) {
            try {
                QvCodec.checkEncrypted(p[3] != null ? (byte[]) p[3] : ((Eco.Result) p[1]).container);
            } catch (QvCodec.QvException e) {
                why = e.getMessage();
            }
        }
        if (why != null) {
            pasteDraft = t;
            pasteProblem = why;
            pasteIncomplete = why.contains("missing");
            showShell();
            return;
        }
        routeParsed(p, "");
    }

    private static String progressText(QvCodec.Event p) {
        if (p.fountain) return (100 * p.have / Math.max(1, p.total)) + " % received. Scan it again to continue from this point.";
        StringBuilder m = new StringBuilder();
        for (int i = 0; i < p.missing.size() && i < 20; i++) m.append(i == 0 ? "" : ", ").append(p.missing.get(i));
        if (p.missing.size() > 20) m.append("…");
        return p.have + " of " + p.total + " QR codes read. Still missing: " + m + ". Add the missing pictures or scan "
                + "them with the camera. The codes already read are kept.";
    }

    private void renderDecoded() {
        QvCodec.Item it = decoded;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(round(Color.WHITE, 16, border()));
        box.setPadding(dp(16), dp(12), dp(16), dp(12));
        boolean open = decodedText != null || decodedFile != null;
        String title = decodedText != null ? "Text" : decodedFile != null ? "File" : "Enter the password";
        if (decodedFromPng && !open) box.addView(tv("✓ Hidden content found.", 14, true, accent()));
        box.addView(tv(title, 17, true, navy()));
        content.addView(box, lpMatchTop(12));

        if (unprotectedPrivateKey()) {
            box.addView(warning("This private key has no password of its own and is not shown. Ask the sender to protect it with"
                    + " a password in File Secure Suite."));
            addReadAnother();
            return;
        }
        if (decodedText != null) {
            box.addView(output(decodedText), lpMatchTop(8));
            LinearLayout r = row();
            Button copy = button("Copy", false);
            copy.setOnClickListener(v -> copyToClipboard(decodedText, true));
            Button share = button("Share…", false);
            share.setOnClickListener(v -> shareText(decodedText, "Share the text"));
            r.addView(copy, weight());
            r.addView(share, weight());
            box.addView(r);
        } else if (decodedFile != null) {
            box.addView(tv("📄 " + decodedFile.name + "  (" + human(decodedFile.data.length) + ")", 15, true, ink()));
            String warn = riskyNote(decodedFile.name);
            if (warn != null) box.addView(warning(warn));
            LinearLayout fr = row();
            Button save = button("Save file…", true);
            save.setOnClickListener(v -> saveDocument(decodedFile.data.clone(), decodedFile.name, mimeFor(decodedFile.name)));
            Button share = button("Share…", false);
            share.setOnClickListener(v -> shareDecoded());
            fr.addView(save, weight());
            fr.addView(share, weight());
            box.addView(fr, lpMatchTop(8));
            box.addView(note("The app keeps no copy. The saved file is not encrypted.\n"
                    + "The app does not scan files for viruses. Open only files you expected."));
        } else {
            final EditText pass = passwordField(box, "Password");
            showToggle(box, pass);
            pass.requestFocus();
            ui.postDelayed(() -> {
                if (!pass.isAttachedToWindow()) return;
                android.view.inputmethod.InputMethodManager k = (android.view.inputmethod.InputMethodManager)
                        getSystemService(INPUT_METHOD_SERVICE);
                if (k != null) k.showSoftInput(pass, 0);
            }, 250);
            Button openBtn = button("Open", true);
            openBtn.setOnClickListener(v -> openDecoded(pass));
            pass.setImeOptions(EditorInfo.IME_ACTION_DONE | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
            pass.setOnEditorActionListener((x, a, e) -> { openDecoded(pass); return true; });
            box.addView(openBtn, lpMatchTop(6));
            if (!decodedFromFile) {
                boolean canCopy = it.data.length <= MAX_COPY;      // a picture can hide up to 2 MB
                box.addView(tv(canCopy ? "To open it later, save or copy it. It stays encrypted."
                        : "To open it later, save it as an .fss3 file. It stays encrypted.", 13, false, muted()),
                        lpMatchTop(12));
                final Button save = button(decodedKept ? "Saved as .fss3" : "Save as .fss3", false);
                save.setOnClickListener(v -> {
                    saveDocument(it.data.clone(), containerFileName(it.data), "application/octet-stream");
                    afterSave = () -> {
                        held.forget(it);
                        if (decoded != it) return;
                        decodedKept = true;
                        save.setText("Saved as .fss3");
                    };
                });
                box.addView(save, lpMatchTop(6));
                Button copyText = button("Copy as FSS3 text", false);
                copyText.setOnClickListener(v -> {
                    copyToClipboard(Fss3.toArmor(it.data), false);      // encrypted: it stays in the clipboard
                    decodedCopied = true;
                    held.forget(it);
                });
                if (canCopy) box.addView(copyText, lpMatchTop(6));
            }
        }
        addReadAnother();
    }

    /** Closes and wipes the content, and goes back to the reading page. */
    private void addReadAnother() {
        Button again = button("Clear and read another", false);
        again.setOnClickListener(v -> {
            boolean locked = decodedText == null && decodedFile == null;
            if (locked && decodedFromCamera && !decodedKept && !decodedCopied) {
                track(new AlertDialog.Builder(this).setTitle("Discard the content?")
                        .setMessage("The content was not saved. To open it later, you must scan the QR code again.")
                        .setNegativeButton("Go back", null)
                        .setPositiveButton("Discard", (d, w) -> { forgetDecoded(); showShell(); })
                        .show());
                return;
            }
            forgetDecoded();
            showShell();
        });
        content.addView(again, lpMatchTop(12));
    }

    /** The same kind of name as the other apps: received_1A2B3C4D_2026-12-24_10-30-00.fss3 */
    private static String containerFileName(byte[] container) {
        String id = "content";
        try {
            byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(container);
            id = String.format(Locale.ROOT, "%02X%02X%02X%02X", h[0], h[1], h[2], h[3]);
        } catch (java.security.NoSuchAlgorithmException ignored) {
            // SHA-256 is always present
        }
        return "received_" + id + "_" + new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.ROOT).format(new Date()) + ".fss3";
    }

    private int failedOpens;
    private long openBlockedUntil;

    private void openDecoded(EditText pass) {
        final QvCodec.Item it = decoded;
        if (it == null) return;
        long wait = openBlockedUntil - System.currentTimeMillis();
        if (wait > 0) {
            toast("Too many attempts. Wait " + ((wait + 999) / 1000) + " seconds.");
            return;
        }
        final char[] pw = chars(pass);
        pass.setText("");
        if (pw.length == 0) {
            toast("Enter the password.");
            return;
        }
        runBusy("Decrypting", () -> {
            try {
                Object[] d = Fss3.decrypt(it.data, new String(pw));
                int type = (Integer) d[0];
                byte[] plain = (byte[]) d[1];
                if (type == Fss3.CONTENT_TEXT) return utf8Strict(plain);
                if (type != Fss3.CONTENT_FILE) throw new Fss3.FssException("Open this content in File Secure Suite 3.");
                Object[] f = Fss3.unpackFile(plain);
                String name = QvCodec.safeFileName((String) f[0]);
                byte[] data = (byte[]) f[1];
                QvCodec.ensureNotExecutable(name, data);
                return new NamedFile(name, data);
            } finally {
                Arrays.fill(pw, '\0');
            }
        }, r -> {
            failedOpens = 0;
            held.forget(it);
            if (r instanceof String) decodedText = (String) r; else decodedFile = (NamedFile) r;
            showShell();
        }, e -> {
            if (e instanceof Fss3.WrongSecret) {
                failedOpens++;
                long delay = Math.min(30, 1L << Math.min(failedOpens - 1, 5)) * 1000L;
                openBlockedUntil = System.currentTimeMillis() + (failedOpens >= 3 ? delay : 0);
            }
            error(e);
        });
    }

    static boolean protectedPrivatePem(String t) {
        return t.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                || (t.contains("PRIVATE KEY-----") && t.contains("Proc-Type: 4,ENCRYPTED"));
    }

    /** True when the decoded content is a PEM private key without a password of its own. */
    private boolean unprotectedPrivateKey() {
        String t = decodedText;
        if (t == null && decodedFile != null && decodedFile.data.length < 64 * 1024) {
            t = new String(decodedFile.data, StandardCharsets.UTF_8);
        }
        return t != null && t.contains("PRIVATE KEY-----") && !protectedPrivatePem(t);
    }

    private static String utf8Strict(byte[] b) throws Fss3.FssException {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(b)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new Fss3.FssException("The text is damaged.");
        }
    }

    /** An encrypted container written as text (FSS3 armor or Base64, FSS2 Base64); null if none. */
    static byte[] containerFromText(String t) {
        if (t == null) return null;
        String c = t.trim();
        if (c.contains(Fss3.MSG_BEGIN)) {
            try {
                return Fss3.fromText(c);
            } catch (Fss3.FssException e) {
                return null;
            }
        }
        int colon = c.indexOf(':');
        if (colon > 0 && colon < 16 && !c.startsWith("RlNTM")) c = c.substring(colon + 1);   // "label:<base64>"
        c = c.replaceAll("\\s", "");
        if (c.length() < 76 || !c.matches("[A-Za-z0-9+/=_-]+")) return null;
        try {
            byte[] d = c.contains("-") || c.contains("_") ? java.util.Base64.getUrlDecoder().decode(c)
                    : java.util.Base64.getDecoder().decode(c);
            return d.length > 5 && d[0] == 'F' && d[1] == 'S' && d[2] == 'S' && (d[3] == '2' || d[3] == '3') ? d : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** An encrypted container (file or text): FSS3 with a password opens in Decode, which asks for
     *  the password; FSS2 and key containers get a clear message. */
    private void openContainer(byte[] blob) {
        try {
            QvCodec.checkEncrypted(blob);
        } catch (QvCodec.QvException e) {
            alert("Cannot open the content", e.getMessage());
            return;
        }
        setDecoded(new QvCodec.Item("A", "encrypted", "", blob, false));
    }

    /** A file: an encrypted container (e.g. a .fss3 from File Secure Suite 3 or SonarLink) or text. */
    private static boolean isContainer(byte[] b) {
        return b.length > 5 && b[0] == 'F' && b[1] == 'S' && b[2] == 'S' && (b[3] == '2' || b[3] == '3');
    }

    /** A complete item from the camera or an image. */
    private void setDecoded(QvCodec.Item it) {
        clearDecoded();
        decoded = it;
        tab = TAB_DECODE;
        try {
            if ("text".equals(it.kind)) {
                decodedText = utf8Strict(it.data);
            } else if ("file".equals(it.kind)) {
                QvCodec.ensureNotExecutable(it.name, it.data);
                decodedFile = new NamedFile(it.name, it.data.clone());   // wiped on its own
            }
        } catch (Exception e) {
            decoded = null;
            showShell();
            error(e);
            return;
        }
        showShell();
    }

    /** Clear button: the content is wiped and the same QR code can be read again. */
    private void forgetDecoded() {
        QvCodec.Item it = decoded;
        clearDecoded();
        held.forget(it);
        if (it != null) assembler.forget(it);
    }

    private void clearDecoded() {
        decoded = null;
        decodedFromPng = decodedFromFile = decodedFromCamera = decodedKept = decodedCopied = false;
        decodedText = null;
        if (decodedFile != null) Arrays.fill(decodedFile.data, (byte) 0);
        decodedFile = null;
    }

    /** Type for Save / Share, from the file extension (unknown types are sent as generic data). */
    static String mimeFor(String name) {
        int dot = name == null ? -1 : name.lastIndexOf('.');
        if (dot < 0 || dot == name.length() - 1) return "application/octet-stream";
        String m = android.webkit.MimeTypeMap.getSingleton()
                .getMimeTypeFromExtension(name.substring(dot + 1).toLowerCase(Locale.ROOT));
        return m == null ? "application/octet-stream" : m;
    }

    /** Shares the decoded file: a copy goes to the private share folder, emptied when the app locks. */
    private void shareDecoded() {
        final NamedFile f = decodedFile;
        if (f == null) return;
        final byte[] data = f.data.clone();
        String n = QvCodec.safeFileName(f.name);
        while (n.startsWith(".")) n = n.substring(1);
        final String name = n.isEmpty() ? "file" : n;
        runBusy("Preparing the file", () -> {
            File out = new File(store.shareDir(), name);
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(out)) {
                o.write(data);
            } finally {
                Arrays.fill(data, (byte) 0);
            }
            return out;
        }, r -> {
            Uri u = ShareProvider.uriFor((File) r);
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType(mimeFor(name));
            i.putExtra(Intent.EXTRA_STREAM, u);
            i.setClipData(ClipData.newRawUri("", u));
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            externalFlow = true;
            try {
                startActivity(Intent.createChooser(i, "Share the file"));
            } catch (ActivityNotFoundException e) {
                toast("No app is available to share the file.");
            }
        }, this::error);
    }

    /** Reads every frame of a video (an animated QR saved as MP4) and feeds the QR codes to Decode QR. */
    private void decodeVideoFromUri(final Uri u) {
        tab = TAB_DECODE;
        runBusy("Reading the video", () -> readVideo(u), r -> {
            Object[] o = (Object[]) r;
            QvCodec.Event ev = (QvCodec.Event) o[0];
            String invalid = (String) o[1];
            int found = (Integer) o[2];
            if (ev != null && (ev.type == QvCodec.Event.COMPLETE || ev.type == QvCodec.Event.TEXT)) {
                setDecoded(ev.item);
                return;
            }
            showShell();
            QvCodec.Event p = assembler.pending();
            if (p != null) {
                alert("Animated QR not complete", progressText(p) + "\n"
                        + "\n"
                        + "Some frames of the video could not be read. Scan the animated QR with the camera to complete "
                        + "it.");
            } else if (invalid != null) {
                alert("Cannot read the QR code", invalid);
            } else {
                alert("No QR code found", found == 0 ? "This video contains no readable QR code. Use the original MP4 saved by QRVaultLink."
                        : "The QR codes in this video were not made with QRVaultLink.");
            }
        }, this::error);
    }

    /** Worker thread (the busy dialog keeps the UI still). Returns {last event, first invalid reason, QR found}. */
    private Object[] readVideo(Uri u) throws Exception {
        android.media.MediaMetadataRetriever mr = new android.media.MediaMetadataRetriever();
        try {
            try {
                mr.setDataSource(this, u);
            } catch (RuntimeException e) {
                throw new Fss3.FssException("This video could not be opened.");
            }
            String hasVideo = mr.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_HAS_VIDEO);
            if (hasVideo != null && !"yes".equals(hasVideo)) throw new Fss3.FssException("This file is not a video.");
            long durMs = parseLong(mr.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_DURATION));
            int count = Build.VERSION.SDK_INT >= 28
                    ? (int) parseLong(mr.extractMetadata(android.media.MediaMetadataRetriever.METADATA_KEY_VIDEO_FRAME_COUNT)) : 0;
            boolean byIndex = count > 0;
            long stepMs = 1000L / QvCodec.VIDEO_FPS;
            int total = byIndex ? count : (int) Math.max(1, durMs / stepMs + 1);
            if (total > MAX_VIDEO_FRAMES) {
                throw new Fss3.FssException("This video is too long. The limit is " + MAX_VIDEO_FRAMES + " frames.");
            }
            QvCodec.Event last = null;
            String invalid = null, prev = null;
            int found = 0;
            for (int i = 0; i < total; i++) {
                Bitmap bm;
                try {
                    bm = byIndex ? frameAt(mr, i) : mr.getFrameAtTime(i * stepMs * 1000L,
                            android.media.MediaMetadataRetriever.OPTION_CLOSEST);
                } catch (RuntimeException e) {
                    bm = null;
                }
                if (bm == null) continue;
                String t;
                try {
                    t = Qr.decode(bm);
                } finally {
                    bm.recycle();
                }
                if (i % 10 == 0) setBusyMessage("Reading the video. Frame " + (i + 1) + " of " + total + progressHint());
                if (t == null || t.equals(prev)) continue;
                prev = t;
                found++;
                QvCodec.Event ev = assembler.add(t);
                if (ev.type == QvCodec.Event.INVALID) {
                    if (invalid == null) invalid = ev.reason;
                    continue;
                }
                last = ev;
                if (ev.type == QvCodec.Event.COMPLETE || ev.type == QvCodec.Event.TEXT) break;
            }
            return new Object[]{last, invalid, found};
        } finally {
            try { mr.release(); } catch (Exception ignored) { }
        }
    }

    @android.annotation.TargetApi(28)
    private static Bitmap frameAt(android.media.MediaMetadataRetriever mr, int i) {
        android.media.MediaMetadataRetriever.BitmapParams bp = new android.media.MediaMetadataRetriever.BitmapParams();
        bp.setPreferredConfig(Bitmap.Config.RGB_565);   // half the memory; enough for black and white codes
        return mr.getFrameAtIndex(i, bp);
    }

    private String progressHint() {
        QvCodec.Event p = assembler.pending();
        return p == null ? "" : "\n" + (100 * p.have / Math.max(1, p.total)) + " % received";
    }

    private static long parseLong(String v) {
        try { return v == null ? 0 : Long.parseLong(v.trim()); } catch (NumberFormatException e) { return 0; }
    }

    private void setBusyMessage(final String m) {
        ui.post(() -> { if (progress != null) progress.setMessage(m); });
    }

    /** A QR read from an image in Decode QR. */
    private void feedDecode(String text) {
        QvCodec.Event ev = assembler.add(text);
        if (ev.type == QvCodec.Event.COMPLETE || ev.type == QvCodec.Event.TEXT) {
            setDecoded(ev.item);
        } else if (ev.type == QvCodec.Event.INVALID) {
            alert("Cannot read the QR code", ev.reason);
        } else {
            tab = TAB_DECODE;
            showShell();
            QvCodec.Event p = assembler.pending();
            if (p != null) toast(progressText(p));
        }
    }

    private static String human(int n) {
        if (n >= 1024 * 1024) return String.format(Locale.ROOT, "%.1f MB", n / 1048576.0);
        if (n >= 1024) return String.format(Locale.ROOT, "%.1f KB", n / 1024.0);
        return n + " bytes";
    }

    private static String riskyNote(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        for (String e : new String[]{".docm", ".dotm", ".xlsm", ".xltm", ".xlsb", ".xlam", ".pptm", ".potm", ".ppam", ".sldm"}) {
            if (n.endsWith(e)) return "This Office file can contain macros. Open it only if you trust the sender.";
        }
        for (String e : new String[]{".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".cab"}) {
            if (n.endsWith(e)) return "This is an archive. Its content is not checked and may include programs.";
        }
        return null;
    }



    /** In About, when unlocked: lock delay (as FSS3 Mobile's "Security lock"). */
    private void aboutSecurity(LinearLayout box) {
        box.addView(tv("Security lock", 17, true, navy()));
        box.addView(tv("The app opens only with your fingerprint, face or phone PIN. It locks after this time without "
                + "activity, or after you leave it.", 13, false, muted()));
        final Spinner delay = new Spinner(this);
        ArrayAdapter<String> da = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, QuickUnlock.LOCK_LABELS);
        da.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        delay.setAdapter(da);
        int cur = 0;
        for (int i = 0; i < QuickUnlock.LOCK_DELAYS.length; i++) if (QuickUnlock.LOCK_DELAYS[i] == quick.lockDelay()) cur = i;
        delay.setSelection(cur);
        delay.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) { quick.setLockDelay(QuickUnlock.LOCK_DELAYS[pos]); }
            @Override public void onNothingSelected(AdapterView<?> p) { }
        });
        LinearLayout spBox = new LinearLayout(this);
        spBox.setBackground(round(Color.WHITE, 12, border()));
        spBox.setPadding(dp(6), dp(2), dp(6), dp(2));
        spBox.addView(delay, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        box.addView(spBox, lpMatch());
        box.addView(tv("Locking clears everything in the app. Only encrypted content scanned with the camera and not yet "
                + "opened or saved stays in memory, for 10 minutes. Files you saved are not deleted.", 13, false, muted()));
        box.addView(space(14));
    }


    // ================================================================ incoming shares

    private void handleIncoming(Intent i) {
        if (i == null || s == null) return;
        String action = i.getAction();
        if (Intent.ACTION_VIEW.equals(action) && i.getData() != null) {
            openIncomingUri(i.getData(), i.getType());
            return;
        }
        if (!Intent.ACTION_SEND.equals(action)) return;
        String text = i.getStringExtra(Intent.EXTRA_TEXT);
        final Uri stream = i.getParcelableExtra(Intent.EXTRA_STREAM);
        String type = i.getType() == null ? "" : i.getType();
        if (stream != null) {
            openIncomingUri(stream, type);
        } else if (text != null && !text.trim().isEmpty()) {
            routeText(text, "");
        }
    }

    /** "Open with" / "Share to": images and videos go to Decode QR, other files are checked for encrypted content. */
    private void openIncomingUri(final Uri u, final String type) {
        // The content decides, not the label: chats often lose the type and the name of a file
        // sent as a document. The first bytes are read off the main thread.
        runBusy("Reading", () -> sniff(head(u)), r -> openIncomingAs(u, type, (String) r), this::error);
    }

    private void openIncomingAs(Uri u, String type, String sniffed) {
        String n = uriName(u).toLowerCase(Locale.ROOT);
        String t = sniffed;
        if (t == null) {
            t = type == null || type.isEmpty() || "application/octet-stream".equals(type)
                    ? getContentResolver().getType(u) : type;
            if (t == null || "application/octet-stream".equals(t)) t = mimeFor(n);
            if (t == null) t = "";
        }
        if (t.startsWith("video/")) {
            decodeVideoFromUri(u);
        } else if ("image/png".equals(t) || n.endsWith(".png")) {
            revealPng(u, true);          // a picture with hidden content, otherwise a QR code
        } else if (t.startsWith("image/")) {
            decodeQrFromUri(u, true);
        } else {
            loadIncomingFile(u);
        }
    }

    /** A shared or opened file: encrypted content opens in Decode QR. */
    private void loadIncomingFile(final Uri u) {
        final String name = uriName(u);
        runBusy("Reading", () -> {
            byte[] b = readUriBytes(u);
            return isContainer(b) ? b : parseText(new String(b, StandardCharsets.UTF_8));   // up to 33 MB: off the screen thread
        }, r -> {
            if (r instanceof byte[]) {
                openContainer((byte[]) r);
                if (decoded != null && decoded.data == r) {
                    decodedFromFile = true;
                    showShell();
                }
            } else {
                routeParsed((Object[]) r, name);
            }
        }, this::error);
    }

    private void routeText(String t, String name) {
        routeParsed(parseText(t), name);
    }

    /** What a text holds: {text, SonarLink/QR eco result, eco error, FSS container}. No UI: safe off the screen thread. */
    static Object[] parseText(String t) {
        Eco.Result eco = null;
        String ecoErr = null;
        try {
            eco = Eco.parse(t);          // SonarLink packets, or the text of QRVaultLink QR codes
        } catch (Eco.EcoException e) {
            ecoErr = e.getMessage();
        }
        byte[] container = null;
        if (eco == null && ecoErr == null && !(t.startsWith("{") && t.indexOf('\n') > 0)
                && !t.contains("-----BEGIN PUBLIC KEY") && !t.contains("PRIVATE KEY-----")) {
            container = containerFromText(t);
        }
        return new Object[]{t, eco, ecoErr, container};
    }

    private void routeParsed(Object[] p, String name) {
        String t = (String) p[0];
        Eco.Result eco = (Eco.Result) p[1];
        String ecoErr = (String) p[2];
        byte[] container = (byte[]) p[3];
        if (ecoErr != null) {
            tab = TAB_DECODE;
            showShell();
            alert("Cannot open the text", ecoErr);
            return;
        }
        if (eco != null) {
            if (eco.container != null) {
                openContainer(eco.container);
            } else {
                setDecoded(new QvCodec.Item("N", eco.file ? "file" : "text", eco.name, eco.plain, false));
            }
            return;
        }
        if (t.startsWith("{") && t.indexOf('\n') > 0) {          // QRVaultLink QR (also with a password)
            feedDecode(t);
            return;
        }
        if (container != null) {
            openContainer(container);
        } else {
            alert("Cannot open the content", "This file does not contain anything to decode. The app opens QR pictures, animated QR videos, "
                    + "PNG pictures with hidden content and FSS3 content with a password.");
        }
    }

    private String uriName(Uri u) {
        try (android.database.Cursor c = getContentResolver().query(u,
                new String[]{android.provider.OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getString(0);
        } catch (Exception ignored) {
            // fall through
        }
        String p = u.getLastPathSegment();
        return p == null ? "file" : p;
    }

    private long uriSize(Uri u) {
        try (android.database.Cursor c = getContentResolver().query(u,
                new String[]{android.provider.OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getLong(0);
        } catch (Exception ignored) {
            // unknown
        }
        return -1;
    }

    /** Reads an encrypted file or Base64 text (Base64 is 4/3 larger than the 25 MB container limit). */
    /** The first bytes of a file, to recognize it by its content. */
    private byte[] head(Uri u) {
        try (InputStream in = open(u)) {
            byte[] b = new byte[16];
            int n = 0, r;
            while (n < b.length && (r = in.read(b, n, b.length - n)) > 0) n += r;
            return Arrays.copyOf(b, n);
        } catch (Exception e) {
            return new byte[0];
        }
    }

    /** Image or video type recognized from the first bytes, or null for anything else. */
    static String sniff(byte[] h) {
        if (h.length >= 8 && (h[0] & 0xff) == 0x89 && h[1] == 'P' && h[2] == 'N' && h[3] == 'G') return "image/png";
        if (h.length >= 3 && (h[0] & 0xff) == 0xFF && (h[1] & 0xff) == 0xD8 && (h[2] & 0xff) == 0xFF) return "image/jpeg";
        if (h.length >= 6 && h[0] == 'G' && h[1] == 'I' && h[2] == 'F' && h[3] == '8') return "image/gif";
        if (h.length >= 12 && h[0] == 'R' && h[1] == 'I' && h[2] == 'F' && h[3] == 'F'
                && h[8] == 'W' && h[9] == 'E' && h[10] == 'B' && h[11] == 'P') return "image/webp";
        if (h.length >= 12 && h[4] == 'f' && h[5] == 't' && h[6] == 'y' && h[7] == 'p') {
            String brand = new String(h, 8, 4, StandardCharsets.ISO_8859_1);
            return brand.startsWith("hei") || brand.startsWith("mif") || brand.startsWith("avi") ? "image/heic" : "video/mp4";
        }
        if (h.length >= 4 && (h[0] & 0xff) == 0x1A && (h[1] & 0xff) == 0x45 && (h[2] & 0xff) == 0xDF
                && (h[3] & 0xff) == 0xA3) return "video/webm";
        return null;
    }

    private byte[] readUriBytes(Uri u) throws Exception {
        int max = (MAX_CONTAINER / 3 + 2) * 4 + 64 * 1024;
        long known = uriSize(u);
        if (known > max) throw new Fss3.FssException("The file is too large. The limit is 25 MB. Open it in File Secure Suite 3 on a computer.");
        try (InputStream in = open(u)) {
            return LocalStore.readLimited(in, max);
        } catch (java.io.IOException e) {
            throw new Fss3.FssException("The file could not be read or exceeds the limit of 25 MB.");
        }
    }

    // ================================================================ activity results

    private void openDocument(int rc, String mime) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        if (rc == RC_QR_IMAGE_DECODE) i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);   // all the images of a set
        try {
            externalFlow = true;
            startActivityForResult(i, rc);
        } catch (ActivityNotFoundException e) {
            toast("No app is available to choose a file.");
        }
    }

    private Runnable afterSave;      // runs once, when the file chosen in saveDocument is written

    private void saveDocument(byte[] data, String name, String mime) {
        afterSave = null;
        if (pendingSave != null) Arrays.fill(pendingSave, (byte) 0);
        pendingSave = data;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        i.putExtra(Intent.EXTRA_TITLE, name);
        try {
            externalFlow = true;
            startActivityForResult(i, RC_SAVE);
        } catch (ActivityNotFoundException e) {
            pendingSave = null;
            toast("No app is available to save files.");
        }
    }
    @Override
    protected void onActivityResult(int rc, int result, Intent data) {
        super.onActivityResult(rc, result, data);
        if (rc == RC_CONFIRM) {
            Runnable r = result == RESULT_OK ? authOk : authFail;
            authOk = authFail = null;
            if (r != null) r.run();
            return;
        }
        if (rc == RC_SAVE) {
            final byte[] bytes = pendingSave;
            final Runnable saved = afterSave;
            pendingSave = null;
            afterSave = null;
            if (result == RESULT_OK && bytes == null) toast("Not saved. The app was locked. Try again.");
            if (result != RESULT_OK || data == null || data.getData() == null || bytes == null) {
                if (bytes != null) Arrays.fill(bytes, (byte) 0);
                return;
            }
            final Uri dest = data.getData();
            runBusy("Saving", () -> {
                try (OutputStream o = getContentResolver().openOutputStream(dest, "wt")) {
                    if (o == null) throw new java.io.IOException("The file could not be saved.");
                    o.write(bytes);
                    return null;
                } finally {
                    Arrays.fill(bytes, (byte) 0);
                }
            }, r -> {
                toast("Saved.");
                if (saved != null) saved.run();
            }, this::error);
            return;
        }
        if (rc == RC_SCAN_DECODE) {
            ScanActivity.onNewPart = null;
            if (result == RESULT_OK) held.hold(ScanActivity.result, clock());
        }
        if (s == null) {
            if (rc == RC_SCAN_DECODE) {              // locked in the meantime: encrypted content waits 10 minutes
                ScanActivity.result = null;
                ScanActivity.assembler = null;
                dropExpired();
                if (result == RESULT_OK && held.get(clock()) != null) {
                    toast("The app was locked. Unlock it to open the content.");
                    return;
                }
            }
            if (result == RESULT_OK) toast("The app was locked. Unlock it and try again.");
            return;
        }
        if (rc == RC_CREATE_FILE && result == RESULT_OK && data != null && data.getData() != null) {
            loadCreateFile(data.getData());
        } else if (rc == RC_OPEN_FSS3 && result == RESULT_OK && data != null && data.getData() != null) {
            openIncomingUri(data.getData(), null);      // any received file: encrypted, QR image, PNG, video
        } else if (rc == RC_QR_IMAGE_DECODE && result == RESULT_OK && data != null
                && (data.getData() != null || data.getClipData() != null)) {
            List<Uri> uris = new ArrayList<>();
            if (data.getClipData() != null) {
                for (int k = 0; k < data.getClipData().getItemCount() && uris.size() < QvCodec.MAX_PARTS; k++) {
                    Uri u = data.getClipData().getItemAt(k).getUri();
                    if (u != null) uris.add(u);
                }
            } else {
                uris.add(data.getData());
            }
            if (uris.size() == 1) decodeQrFromUri(uris.get(0), true); else decodeImages(uris);
        } else if (rc == RC_VIDEO_DECODE && result == RESULT_OK && data != null && data.getData() != null) {
            decodeVideoFromUri(data.getData());
        } else if (rc == RC_PNG_REVEAL && result == RESULT_OK && data != null && data.getData() != null) {
            revealPng(data.getData(), false);
        } else if (rc == RC_SCAN_DECODE) {
            QvCodec.Item it = ScanActivity.result;
            ScanActivity.result = null;
            ScanActivity.assembler = null;
            if (result == RESULT_OK && it != null) {
                setDecoded(it);
                decodedFromCamera = decoded != null;
            }
            else { tab = TAB_DECODE; showShell(); }
        }
    }

    /** Several images at once (the codes of a set): every QR read is added; one summary at the end. */
    private void decodeImages(final List<Uri> uris) {
        runBusy("Reading " + uris.size() + " pictures", () -> {
            List<String> texts = new ArrayList<>();
            int failed = 0;
            for (Uri u : uris) {
                String t = null;
                try {
                    t = qrFromUri(u);
                } catch (Exception ignored) {
                    // counted below
                }
                if (t == null) failed++; else texts.add(t);
            }
            return new Object[]{texts, failed};
        }, r -> {
            Object[] o = (Object[]) r;
            @SuppressWarnings("unchecked") List<String> texts = (List<String>) o[0];
            int failed = (Integer) o[1];
            QvCodec.Item done = null;
            String invalid = null;
            for (String t : texts) {
                QvCodec.Event ev = assembler.add(t);
                if ((ev.type == QvCodec.Event.COMPLETE || ev.type == QvCodec.Event.TEXT) && done == null) done = ev.item;
                else if (ev.type == QvCodec.Event.INVALID) invalid = ev.reason;
            }
            String notRead = failed == 0 ? "" : failed + (failed == 1 ? " picture has" : " pictures have")
                    + " no readable QR code. Use the original PNG files or take a sharper photo.";
            if (done != null) {
                setDecoded(done);
                if (failed > 0) alert("Some pictures were not read", notRead);
                return;
            }
            tab = TAB_DECODE;
            showShell();
            QvCodec.Event p = assembler.pending();
            String msg = p != null ? progressText(p) : invalid != null ? invalid : "No QRVaultLink code found.";
            alert(texts.size() + " of " + uris.size() + " pictures read", msg + (notRead.isEmpty() ? "" : "\n\n" + notRead));
        }, this::error);
    }

    /** The text of the QR code in an image, or null if none can be read. */
    private String qrFromUri(Uri u) throws Exception {
        for (int max : new int[]{2000, 1200, 3000}) {
            Bitmap bm = loadBitmap(u, max);
            if (bm == null) return null;
            String t = Qr.decode(bm);
            bm.recycle();
            if (t != null) return t;
        }
        return null;
    }

    static final String CHAT_FILES_NOTE = "Files received in a chat are usually in Recent, Download or WhatsApp Documents. The app "
            + "recognizes them by their content, whatever their name.";

    static final String PNG_DISCLAIMER = "A picture with hidden content must be received as a document, not as a photo. Apps compress "
            + "photos and the hidden content is lost.";

    /** Reveal PNG: the hidden FSS3 container opens in Decode QR, which asks for the password.
     *  orQr: a shared picture; if it hides nothing, it is read as a QR code instead. */
    private void revealPng(final Uri u, final boolean orQr) {
        runBusy("Looking for hidden content", () -> {
            long known = uriSize(u);
            if (known > PngStego.MAX_FILE) throw new Fss3.FssException("The picture is too large. The limit is 80 MB.");
            try (InputStream in = open(u)) {
                return PngStego.reveal(new java.io.BufferedInputStream(in, 64 * 1024));
            } catch (PngStego.StegoException e) {
                if (orQr && (PngStego.NOTHING.equals(e.getMessage()) || PngStego.NOT_PNG.equals(e.getMessage()))) {
                    return null;
                }
                throw new Fss3.FssException(e.getMessage());
            }
        }, r -> {
            if (r == null) {
                decodeQrFromUri(u, true);
                return;
            }
            byte[] blob = (byte[]) r;
            try {
                QvCodec.checkEncrypted(blob);
            } catch (QvCodec.QvException x) {
                tab = TAB_DECODE;
                showShell();
                alert("Reveal PNG", x.getMessage());
                return;
            }
            setDecoded(new QvCodec.Item("A", "encrypted", "", blob, false));
            decodedFromPng = true;
            showShell();
        }, e -> {
            tab = TAB_DECODE;
            showShell();
            alert("Reveal PNG", e instanceof Fss3.FssException ? e.getMessage()
                    : "The picture could not be read.");
        });
    }

    private void decodeQrFromUri(final Uri u, final boolean forDecode) {
        runBusy("Reading the QR code", () -> {
            for (int max : new int[]{2000, 1200, 3000}) {
                Bitmap bm = loadBitmap(u, max);
                if (bm == null) throw new Fss3.FssException("The picture could not be opened.");
                String t = Qr.decode(bm);
                bm.recycle();
                if (t != null) return t;
            }
            throw new Fss3.FssException("No QR code found. The whole code must be visible and sharp.");
        }, r -> {
            String t = (String) r;
            feedDecode(t);
        }, this::error);
    }

    private Bitmap loadBitmap(Uri u, int maxDim) throws Exception {
        android.graphics.BitmapFactory.Options o = new android.graphics.BitmapFactory.Options();
        o.inJustDecodeBounds = true;
        try (InputStream in = open(u)) {
            android.graphics.BitmapFactory.decodeStream(in, null, o);
        }
        if (o.outWidth <= 0 || o.outHeight <= 0) return null;
        int sample = 1;
        while (Math.max(o.outWidth, o.outHeight) / (sample * 2) >= maxDim) sample *= 2;
        android.graphics.BitmapFactory.Options d = new android.graphics.BitmapFactory.Options();
        d.inSampleSize = sample;
        try (InputStream in = open(u)) {
            return android.graphics.BitmapFactory.decodeStream(in, null, d);
        }
    }

    private InputStream open(Uri u) throws Exception {
        if ("file".equals(u.getScheme())) {
            File f = new File(u.getPath());
            if (!f.getCanonicalPath().startsWith(store.shareDir().getCanonicalPath())) throw new SecurityException();
            return new java.io.FileInputStream(f);
        }
        InputStream in = getContentResolver().openInputStream(u);
        if (in == null) throw new java.io.IOException("The file could not be opened.");
        return in;
    }

    private String readUriText(Uri u) throws Exception {
        try (InputStream in = open(u)) {
            byte[] b = LocalStore.readLimited(in, 4 * 1024 * 1024);
            return new String(b, StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            throw new Fss3.FssException("The file could not be read or is too large.");
        }
    }

    // ================================================================ About, introduction, licenses

    static final String LNURL = "lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhw"
            + "m30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq";     // same address as FSS and SonarLink desktop
    /** QR of LNURL, the same matrix as File Secure Suite and SonarLink desktop (CREDITS_QR_MATRIX). */
    private static final String[] CREDITS_QR = {
            "11111110001010100001110100001011101111111", "10000010010000000010000001011110001000001",
            "10111010111000000001111110101000101011101", "10111010111010101011100001111100001011101",
            "10111010110101110011011101100011101011101", "10000010101011010110001011110100001000001",
            "11111110101010101010101010101010101111111", "00000000110010001001011100011011000000000",
            "10111110011010010101101101010111101111100", "00010100010000010011010110101001011111111",
            "11001010110011001100000010110010000010000", "10000000110111010000110110100000010001010",
            "01001111001111010100101101110100100000111", "11001001001110100001100101101001111110001",
            "10111010111000011100110000111000101001000", "00011101110000000011010010111010010111010",
            "10010011000100100100000001001101110001111", "00101100000101000101111111101111101111011",
            "10001011111000001100100010010110000000100", "11110101111001000110111000010000100010011",
            "11010011111100010000001011100100100101110", "10000100111110011111111101101101111110111",
            "11011011100000101110110010011010110101100", "00101000000000001001011000001011001010010",
            "11110010000101100101001011111101100101111", "10100000001000100001110101001011101111111",
            "11001111001110001000011010011110011100100", "01001101110110110010010010011010111001000",
            "10000111110110011100001101110110100101110", "11110000001000001011100100001001011110011",
            "10100011110001110100010011011000010010100", "10010101011111101000110100111000100010011",
            "10111110111111101100100011000100111111101", "00000000100111111001111100101011100011001",
            "11111110000100100010000010110001101010010", "10000010100010110001010010110001100011010",
            "10111010111011011010001001001100111110111", "10111010111111011101101100101010000101011",
            "10111010101000101000111011110101011110100", "10000010010001011010011110110000100111010",
            "11111110100111010000101111111101000110100",
    };

    private static Bitmap creditsQr(int module) {
        int n = CREDITS_QR.length, quiet = 4, size = (n + 2 * quiet) * module;
        int[] px = new int[size * size];
        Arrays.fill(px, Color.WHITE);
        for (int y = 0; y < n; y++) {
            for (int x = 0; x < n; x++) {
                if (CREDITS_QR[y].charAt(x) != '1') continue;
                for (int dy = 0; dy < module; dy++) {
                    int row = ((y + quiet) * module + dy) * size + (x + quiet) * module;
                    Arrays.fill(px, row, row + module, Color.BLACK);
                }
            }
        }
        return Bitmap.createBitmap(px, size, size, Bitmap.Config.ARGB_8888);
    }

    private Runnable backAction;   // where the Back button goes from About / introduction

    @Override
    public void onBackPressed() {
        if (backAction != null) {
            Runnable r = backAction;
            backAction = null;
            r.run();
            return;
        }
        super.onBackPressed();
    }

    private void leaveOverlay() {
        backAction = null;
        if (s != null) showShell(); else showGate();
    }

    private void showAbout() {
        captureFieldsSafe();
        backAction = this::leaveOverlay;
        LinearLayout box = page();
        Button back = smallButton("← Back");
        back.setOnClickListener(v -> leaveOverlay());
        box.addView(back, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        box.addView(tv("About", 26, true, navy()));
        box.addView(tv("QRVaultLink Mobile " + VERSION, 14, false, muted()));
        TextView desc = tv("Private texts and files through QR codes, with no network, cloud or e-mail. The app works with "
                + "QRVaultLink on a computer, File Secure Suite 3, FSS3 Mobile and SonarLink.", 15, true, ink());
        desc.setPadding(0, dp(12), 0, dp(8));
        box.addView(desc);
        if (s != null) aboutSecurity(box);
        box.addView(tv("Features", 17, true, navy()));
        box.addView(tv("• Create QR: a text up to 8 KB or a file up to 100 KB becomes a QR code or an animated QR, with"
                + " or without a password\n"
                + "• Decode QR: reads QR codes, sets and animated QR with the camera, from pictures or from "
                + "videos\n"
                + "• Reveal PNG: opens a message or a file hidden in a picture by QRVaultLink on a computer\n"
                + "• Also opens .fss3 files, FSS3 messages, SonarLink packets and the text of QR codes read with "
                + "another app\n"
                + "• Encrypted content can be saved as an .fss3 file or copied as FSS3 text, and opened later\n"
                + "• Files shared from a chat with Share or Open with go directly to Decode QR", 14, false, ink()));
        box.addView(space(14));
        box.addView(tv("Security", 17, true, navy()));
        box.addView(tv("• FSS3 format of File Secure Suite 3, with Argon2id, HKDF-SHA-256 and AES-256-GCM\n"
                + "• Your own password, from 12 to 128 characters, or one generated by the app\n"
                + "• No keys and no contacts. The same password opens the content in every app that supports "
                + "FSS3\n"
                + "• App lock with fingerprint, face or phone PIN\n"
                + "• Texts, files and passwords are never saved by the app\n"
                + "• Screenshots and screen recording are blocked, and the recent apps show no preview\n"
                + "• Copied texts and passwords are removed from the clipboard after 15 seconds. Encrypted text is not removed\n"
                + "• No Internet permission and no backup", 14, false, ink()));
        box.addView(space(14));
        box.addView(tv("Limitations", 17, true, navy()));
        box.addView(tv("• For files over 100 KB, use File Secure Suite 3 or FSS3 Mobile and send the .fss3 file\n"
                + "• Send QR pictures, videos and PNG pictures as documents, not as photos\n"
                + "• A lost password cannot be recovered. There is no master key\n"
                + "• Never send the password together with the QR code. Use a separate secure channel\n"
                + "• Content encrypted with keys or in the FSS2 format opens only in File Secure Suite 3 on a "
                + "computer\n"
                + "• Messages with attached files open in File Secure Suite 3 or FSS3 Mobile", 14, false, ink()));
        box.addView(space(14));
        box.addView(tv("A note on responsible use", 17, true, navy()));
        box.addView(tv("QRVaultLink Mobile is a neutral tool made to protect privacy. Each person is responsible for "
                + "how they use it. Please use it responsibly and lawfully. The software is open source and is "
                + "provided as is, without warranty. The author accepts no liability for how others use it.", 14, false, muted()));
        box.addView(space(14));
        box.addView(tv("Support the project with a Lightning donation", 17, true, navy()));
        LinearLayout don = new LinearLayout(this);
        don.setOrientation(LinearLayout.VERTICAL);
        don.setGravity(Gravity.CENTER_HORIZONTAL);
        don.setBackground(round(Color.WHITE, 16, border()));
        don.setPadding(dp(14), dp(12), dp(14), dp(12));
        ImageView qr = new ImageView(this);
        qr.setAdjustViewBounds(true);
        qr.setContentDescription("Lightning donation QR code");
        qr.setImageBitmap(creditsQr(12));
        don.addView(qr, new LinearLayout.LayoutParams(dp(200), dp(200)));
        TextView addr = tv(LNURL, 11, false, ink());
        addr.setTypeface(Typeface.MONOSPACE);
        addr.setTextIsSelectable(true);
        addr.setPadding(0, dp(8), 0, dp(4));
        don.addView(addr);
        Button copy = button("Copy Lightning address", false);
        copy.setOnClickListener(v -> copyToClipboard(LNURL, false));
        don.addView(copy, lpMatch());
        LinearLayout.LayoutParams dlp = lpMatch();
        dlp.setMargins(0, dp(6), 0, dp(6));
        box.addView(don, dlp);
        box.addView(space(14));
        box.addView(tv("Open source and licenses", 17, true, navy()));
        box.addView(tv("QRVaultLink Mobile © 2025-2026 is released under the MIT License.\n"
                + "The QR codes use ZXing core 3.5.3 \u00A9 ZXing authors, Apache License 2.0.\n"
                + "Argon2id and HKDF use Bouncy Castle \u00A9 The Legion of the Bouncy Castle Inc., MIT License.\n"
                + "Guide, formats and source code are at github.com/marianopeluso/QRVaultLink", 14, false, ink()));
        Button mit = button("MIT License", false);
        mit.setOnClickListener(v -> showLicense("MIT License", R.raw.license_mit));
        box.addView(mit, lpMatch());
        Button apache = button("Apache 2.0 (ZXing)", false);
        apache.setOnClickListener(v -> showLicense("Apache License 2.0, ZXing", R.raw.license_zxing_apache2));
        box.addView(apache, lpMatch());
        Button bc = button("MIT License (Bouncy Castle)", false);
        bc.setOnClickListener(v -> showLicense("MIT License, Bouncy Castle", R.raw.license_bouncycastle));
        box.addView(bc, lpMatch());
        Button intro = button("Show the introduction again", false);
        intro.setOnClickListener(v -> showIntro(0, true));
        box.addView(intro, lpMatch());
        if (s != null) {
            box.addView(space(18));
            Button reset = button("RESET APP", false);
            reset.setTextColor(danger());
            reset.setOnClickListener(v -> resetApp());
            box.addView(reset, lpMatch());
            box.addView(tv("The app starts again as new. Files you saved are not deleted.", 12, false, muted()));
        }
        setContentView(scroll(box));
    }

    private void showLicense(String title, int rawId) {
        String text;
        try (InputStream in = getResources().openRawResource(rawId)) {
            text = new String(LocalStore.readLimited(in, 256 * 1024), StandardCharsets.UTF_8);
        } catch (Exception e) {
            text = "License text not available.";
        }
        TextView t = tv(text, 11, false, ink());
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        t.setPadding(dp(18), dp(10), dp(18), dp(10));
        ScrollView sv = new ScrollView(this);
        sv.addView(t);
        track(new AlertDialog.Builder(this).setTitle(title).setView(sv).setPositiveButton("Close", null).show());
    }

    private static final String[][] INTRO = {
            {"Welcome to QRVaultLink",
                    "Send texts and small files through QR codes, from a screen to a camera, between phones and "
                            + "computers.\n"
                            + "\n"
                            + "No account, no server, no Internet permission. Nothing is saved on the phone unless you choose "
                            + "to save it."},
            {"Password",
                    "With a password, the content is encrypted in the FSS3 format of File Secure Suite 3. Use your "
                            + "own password, from 12 to 128 characters, or let the app generate one. The receiver opens the "
                            + "content with the same password.\n"
                            + "\n"
                            + "Without a password, anyone who sees the code can read it."},
            {"One QR or an animated QR",
                    "• A short text or a small file becomes one QR code, which you can save or share as a picture.\n"
                            + "• Larger content becomes an animated QR, a code that changes on the screen. You can save or "
                            + "share it as an MP4 video.\n"
                            + "• The limit is 8 KB for a text and 100 KB for a file."},
            {"Before you send",
                    "• Never send the password together with the QR code. Use a separate secure channel.\n"
                            + "• A lost password cannot be recovered.\n"
                            + "• Send pictures and videos as documents. Chat apps compress photos and can make the codes "
                            + "unreadable.\n"
                            + "• The app locks after a period without activity and clears everything in it. Only encrypted "
                            + "content scanned with the camera stays in memory, for 10 minutes. You can change the "
                            + "lock time in About."}};

    private void showIntro(final int step, final boolean fromAbout) {
        backAction = step > 0 ? () -> showIntro(step - 1, fromAbout) : (fromAbout ? this::showAbout : this::finishIntro);
        LinearLayout box = page();
        box.addView(space(30));
        TextView dots = tv(stepDots(step), 16, true, accent());
        dots.setGravity(Gravity.CENTER);
        box.addView(dots);
        TextView t = tv(INTRO[step][0], 24, true, navy());
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(14), 0, dp(14));
        box.addView(t);
        box.addView(tv(INTRO[step][1], 16, false, ink()));
        box.addView(space(24));
        boolean last = step == INTRO.length - 1;
        Button next = button(last ? (fromAbout ? "Done" : "Get started") : "Next", true);
        next.setOnClickListener(v -> {
            if (!last) showIntro(step + 1, fromAbout);
            else if (fromAbout) showAbout();
            else finishIntro();
        });
        box.addView(next, lpMatch());
        if (!last) {
            TextView skip = link(fromAbout ? "Close" : "Skip");
            skip.setOnClickListener(v -> { if (fromAbout) showAbout(); else finishIntro(); });
            box.addView(skip);
        }
        setContentView(scroll(box));
    }

    private static String stepDots(int step) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < INTRO.length; i++) b.append(i == step ? "● " : "○ ");
        return b.toString().trim();
    }

    private void finishIntro() {
        backAction = null;
        quick.setIntroSeen(true);
        showGate();
    }


    private void captureFieldsSafe() {
        if (s != null) captureFields();
    }

    // ================================================================ clipboard & sharing

    private void copyToClipboard(String text, boolean sensitive) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData clip = ClipData.newPlainText(sensitive ? "QRVaultLink text" : "QRVaultLink", text);
        if (sensitive) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        ensureClipListener(cm);
        cm.setPrimaryClip(clip);
        ui.removeCallbacks(clipClear);
        if (sensitive) {
            clipText = text;
            clipSetAt = System.currentTimeMillis();
            clipChangedByOthers = false;
            ui.postDelayed(clipClear, CLIP_CLEAR_MS);
            toast("Copied. It will be removed from the clipboard in 15 seconds.");
        } else {
            clipText = null;
            toast("Copied.");
        }
    }

    private String clipboardText() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip().getItemCount() > 0) {
            CharSequence t = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            return t == null ? "" : t.toString();
        }
        return "";
    }

    private void ensureClipListener(ClipboardManager cm) {
        if (clipListener != null) return;
        clipListener = () -> {
            if (clipText != null && System.currentTimeMillis() - clipSetAt > 1000) clipChangedByOthers = true;
        };
        cm.addPrimaryClipChangedListener(clipListener);
    }

    /** Clears the clipboard only if it still holds the decrypted text we put there. */
    private void clearClipboardIfOurs() {
        ui.removeCallbacks(clipClear);
        if (clipText == null) return;
        String ours = clipText;
        clipText = null;
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            boolean stillOurs;
            ClipData cur = null;
            try { cur = cm.getPrimaryClip(); } catch (Exception ignored) { }
            if (cur != null && cur.getItemCount() > 0) {
                CharSequence t = cur.getItemAt(0).getText();
                stillOurs = t != null && ours.contentEquals(t);
            } else {
                // Clipboard not readable from the background (Android 10+): rely on change tracking.
                stillOurs = !clipChangedByOthers && cur == null;
            }
            if (stillOurs) {
                if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
                else cm.setPrimaryClip(ClipData.newPlainText("", ""));
            }
        } catch (Exception ignored) {
            // best effort
        }
    }

    private String readClipboard() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData c = cm.getPrimaryClip();
        if (c == null || c.getItemCount() == 0) return null;
        CharSequence t = c.getItemAt(0).coerceToText(this);
        return t == null || t.length() == 0 ? null : t.toString();
    }

    private void shareText(String text, String title) {
        Intent i = new Intent(Intent.ACTION_SEND);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TEXT, text);
        externalFlow = true;
        startActivity(Intent.createChooser(i, title));
    }

    // ================================================================ background work

    private interface Work { Object run() throws Exception; }
    private interface Done { void run(Object r); }
    private interface Fail { void run(Exception e); }

    private void runBusy(String msg, Work work, Done done, Fail fail) {
        final ProgressDialog pd = new ProgressDialog(this);
        pd.setMessage(msg);
        pd.setCancelable(false);
        pd.show();
        progress = pd;
        final Session started = s;
        worker.submit(() -> {
            Object r = null;
            Exception err = null;
            try {
                r = work.run();
            } catch (Exception e) {
                err = e;
            } catch (OutOfMemoryError e) {
                err = new Fss3.FssException("This phone does not have enough memory for this file. Use File Secure Suite 3 on a computer.");
            }
            final Object fr = r;
            final Exception fe = err;
            ui.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                try { pd.dismiss(); } catch (Exception ignored) { }
                if (progress == pd) progress = null;
                // Work started while unlocked is dropped if the app was locked in the meantime.
                if (started != null && s != started) return;
                if (fe != null) fail.run(fe); else done.run(fr);
            });
        });
    }

    private void error(Exception e) {
        String m;
        if (e instanceof Fss3.FssException || e instanceof QvCodec.QvException) m = e.getMessage();
        else if (e instanceof java.io.IOException) m = "The file could not be read or saved.";
        else m = "The operation could not be completed.";
        alert("Operation not completed", m);
    }

    // ================================================================ UI helpers

    private void alert(String title, String msg) {
        track(new AlertDialog.Builder(this).setTitle(title).setMessage(msg).setPositiveButton("OK", null).show());
    }

    /** Remember open dialogs so that locking can close them (their actions need an unlocked session). */
    private void track(AlertDialog d) {
        openDialogs.add(d);
        d.setOnDismissListener(x -> openDialogs.remove(d));
    }

    private void dialog(String title, View body, String ok, Runnable action) {
        ScrollView sv = new ScrollView(this);
        sv.addView(body);
        final boolean needsSession = s != null;
        track(new AlertDialog.Builder(this).setTitle(title).setView(sv)
                .setNegativeButton("Cancel", null)
                .setPositiveButton(ok, (d, w) -> {
                    if (needsSession && s == null) return;
                    action.run();
                })
                .show());
    }

    /** Like dialog(), but the dialog stays open when the action returns false (e.g. a field to fix). */
    /** Like dialog(), but it closes only with its buttons (a received key is not lost by a stray tap). */
    private void dialogNoDismiss(String title, View body, String ok, Runnable action) {
        ScrollView sv = new ScrollView(this);
        sv.addView(body);
        final boolean needsSession = s != null;
        AlertDialog d = new AlertDialog.Builder(this).setTitle(title).setView(sv)
                .setCancelable(false)
                .setNegativeButton("Discard", null)
                .setPositiveButton(ok, (x, w) -> {
                    if (needsSession && s == null) return;
                    action.run();
                })
                .create();
        d.setCanceledOnTouchOutside(false);
        d.show();
        track(d);
    }

    private void dialogKeepOpen(String title, View body, String ok, java.util.function.BooleanSupplier action) {
        ScrollView sv = new ScrollView(this);
        sv.addView(body);
        final boolean needsSession = s != null;
        final AlertDialog d = new AlertDialog.Builder(this).setTitle(title).setView(sv)
                .setNegativeButton("Cancel", null)
                .setPositiveButton(ok, null)
                .create();
        d.setOnShowListener(x -> d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (needsSession && s == null) {
                d.dismiss();
                return;
            }
            if (action.getAsBoolean()) d.dismiss();
        }));
        d.show();
        track(d);
    }

    private void toast(String m) {
        Toast.makeText(this, m, Toast.LENGTH_SHORT).show();
    }

    private LinearLayout page() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(24), dp(20), dp(24), dp(30));
        l.setBackgroundColor(paper());
        return l;
    }

    private LinearLayout dialogBox() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(22), dp(8), dp(22), 0);
        return l;
    }

    private ScrollView scroll(View v) {
        ScrollView s = new ScrollView(this);
        s.setFillViewport(true);
        s.setBackgroundColor(paper());
        s.addView(v);
        return s;
    }

    private View space(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(h)));
        return v;
    }

    private void header(String a, String b) {
        content.addView(tv(a, 24, true, navy()));
        TextView t = tv(b, 14, false, muted());
        t.setPadding(0, dp(2), 0, dp(12));
        content.addView(t);
    }

    private TextView label(String s) {
        TextView t = tv(s, 13, true, muted());
        t.setPadding(0, dp(12), 0, dp(4));
        return t;
    }

    private TextView note(String s) {
        TextView t = tv(s, 12, false, muted());
        t.setPadding(0, dp(6), 0, dp(6));
        return t;
    }

    private TextView warning(String s) {
        TextView t = tv("⚠ " + s, 13, true, Color.rgb(126, 75, 20));
        t.setBackground(round(Color.rgb(255, 241, 210), 12, 0));
        t.setPadding(dp(12), dp(8), dp(12), dp(8));
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(10), 0, dp(6));
        t.setLayoutParams(lp);
        return t;
    }

    private View card(String title, String body) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackground(round(Color.WHITE, 16, Color.rgb(226, 232, 240)));
        l.setPadding(dp(16), dp(12), dp(16), dp(12));
        l.addView(tv(title, 16, true, navy()));
        TextView b = tv(body, 14, false, muted());
        b.setPadding(0, dp(4), 0, 0);
        l.addView(b);
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(6), 0, dp(8));
        l.setLayoutParams(lp);
        return l;
    }

    private TextView output(String s) {
        TextView t = tv(s, 12, false, ink());
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        t.setMaxLines(10);
        t.setVerticalScrollBarEnabled(true);
        t.setMovementMethod(new android.text.method.ScrollingMovementMethod());
        t.setBackground(round(Color.WHITE, 12, border()));
        t.setPadding(dp(12), dp(10), dp(12), dp(10));
        return t;
    }

    private TextView tv(String s, int sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setTypeface(Typeface.create("sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL));
        t.setLineSpacing(0f, 1.1f);
        return t;
    }

    private TextView link(String s) {
        TextView v = tv(s, 14, true, accent());
        v.setGravity(Gravity.CENTER);
        v.setPadding(0, dp(22), 0, dp(10));
        return v;
    }

    private EditText baseField(LinearLayout parent, String hint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setTextColor(ink());
        e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setBackground(round(Color.WHITE, 12, border()));
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        e.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence c, int a, int b, int d) { }
            @Override public void onTextChanged(CharSequence c, int a, int b, int d) { armIdle(); }
            @Override public void afterTextChanged(Editable x) { }
        });
        LinearLayout.LayoutParams p = lpMatch();
        p.setMargins(0, dp(6), 0, dp(6));
        parent.addView(e, p);
        return e;
    }

    /** Show / Hide button for password fields (hidden by default, as in FSS3 Mobile). */
    private Button showButton(final EditText... fields) {
        final Button b = smallButton("Show");
        b.setOnClickListener(v -> {
            boolean on = !isVisiblePw(fields[0]);
            for (EditText e : fields) setPwVisible(e, on);
            b.setText(on ? "Hide" : "Show");
        });
        for (EditText e : fields) e.setTag(b);          // Generate shows the password and turns it into "Hide"
        return b;
    }

    private static boolean isVisiblePw(EditText e) {
        return (e.getInputType() & InputType.TYPE_MASK_VARIATION) == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
    }

    private void setPwVisible(EditText e, boolean on) {
        int sel = e.getSelectionEnd();
        e.setInputType(InputType.TYPE_CLASS_TEXT | (on ? InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                : InputType.TYPE_TEXT_VARIATION_PASSWORD));
        e.setTypeface(Typeface.DEFAULT);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        if (sel >= 0) e.setSelection(Math.min(sel, e.length()));
        if (e.getTag() instanceof Button) ((Button) e.getTag()).setText(on ? "Hide" : "Show");
    }

    /** A password field to open content, with its Show / Hide button on the right. */
    private void showToggle(LinearLayout parent, final EditText... fields) {
        LinearLayout r = row();
        r.addView(showButton(fields), weight());
        parent.addView(r);
    }

    /** Password for encryption: the user's own (12-128 characters) or one generated by the app
     *  (12 random characters, as in FSS3 Mobile), with Show and Copy. With confirm, a second field. */
    private EditText[] passwordChoice(LinearLayout parent, String hint, boolean confirm) {
        final EditText p1 = passwordField(parent, hint);
        final EditText p2 = confirm ? passwordField(parent, "Repeat the password") : null;
        LinearLayout r = row();
        Button gen = smallButton("Generate");
        gen.setOnClickListener(v -> {
            String g = Fss3.generateCharacters();
            p1.setText(g);
            if (p2 != null) p2.setText(g);
            for (EditText e : p2 == null ? new EditText[]{p1} : new EditText[]{p1, p2}) setPwVisible(e, true);
            toast("Password generated. Keep a copy in a safe place.");
        });
        Button copy = smallButton("Copy");
        copy.setOnClickListener(v -> {
            String t = p1.getText().toString();
            if (!t.isEmpty()) copyToClipboard(t, true);
        });
        Button show = p2 == null ? showButton(p1) : showButton(p1, p2);
        r.addView(show, weight());
        r.addView(gen, weight());
        r.addView(copy, weight());
        parent.addView(r);
        return p2 == null ? new EditText[]{p1} : new EditText[]{p1, p2};
    }

    private EditText passwordChooser(LinearLayout parent, String hint) {
        return passwordChoice(parent, hint, false)[0];
    }

    private EditText passwordField(LinearLayout parent, String hint) {
        EditText e = baseField(parent, hint);
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return e;
    }

    private EditText textField(LinearLayout parent, String hint, boolean multi) {
        EditText e = baseField(parent, hint);
        int type = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        if (multi) {
            type |= InputType.TYPE_TEXT_FLAG_MULTI_LINE;
            e.setMinLines(4);
            e.setMaxLines(12);
            e.setGravity(Gravity.TOP | Gravity.START);
        } else {
            e.setSingleLine(true);
        }
        e.setInputType(type);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return e;
    }

    private Button button(String s, boolean primary) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(14);
        b.setMinHeight(dp(48));
        b.setMinimumHeight(dp(48));
        b.setTextColor(primary ? Color.WHITE : navy());
        b.setBackground(round(primary ? accent() : Color.WHITE, 14, primary ? 0 : border()));
        b.setPadding(dp(10), dp(8), dp(10), dp(8));   // a wrapped label makes the button taller, never clipped
        b.setStateListAnimator(null);
        return b;
    }

    /** Full-width action with a bold title and a short hint underneath, clearly a button to tap. */
    private Button actionButton(String title, String hint) {
        Button b = new Button(this);
        android.text.SpannableStringBuilder t = new android.text.SpannableStringBuilder(title);
        t.setSpan(new android.text.style.StyleSpan(Typeface.BOLD), 0, title.length(), 0);
        int st = t.length() + 1;
        t.append("\n").append(hint);
        t.setSpan(new android.text.style.RelativeSizeSpan(0.82f), st, t.length(), 0);
        t.setSpan(new android.text.style.ForegroundColorSpan(muted()), st, t.length(), 0);
        b.setText(t);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTextColor(accent());
        b.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        b.setMinHeight(dp(56));
        b.setPadding(dp(14), dp(8), dp(14), dp(8));
        b.setBackground(round(soft(), 14, accent()));
        b.setStateListAnimator(null);
        return b;
    }

    private LinearLayout.LayoutParams lpMatchTop(int topDp) {
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(topDp), 0, 0);
        return lp;
    }

    private Button smallButton(String s) {
        Button b = button(s, false);
        b.setTextSize(13);
        b.setMinHeight(dp(38));
        b.setMinimumHeight(dp(38));
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        return b;
    }

    /** Header title. Name and version stay side by side when they fit. Otherwise the name gets
     *  a little smaller (not below 17sp) and, if that is still not enough, the version moves to
     *  its own line under the name. The About / Lock buttons keep their size. */
    private void fitTitle(final LinearLayout row, final TextView name, final TextView ver) {
        row.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                if (!row.getViewTreeObserver().isAlive()) return true;
                View parent = (View) row.getParent();
                int avail = parent == null ? 0 : parent.getWidth() - parent.getPaddingLeft() - parent.getPaddingRight();
                if (avail <= 0) return true;                 // not measured yet
                row.getViewTreeObserver().removeOnPreDrawListener(this);
                boolean changed = false;
                float min = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 17, getResources().getDisplayMetrics());
                while (textWidth(name) + textWidth(ver) > avail && name.getTextSize() > min) {
                    name.setTextSize(TypedValue.COMPLEX_UNIT_PX, name.getTextSize() - 1f);
                    changed = true;
                }
                if (textWidth(name) + textWidth(ver) > avail) {
                    row.setOrientation(LinearLayout.VERTICAL);
                    ver.setText("v" + VERSION);
                    float min2 = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 14, getResources().getDisplayMetrics());
                    while (textWidth(name) > avail && name.getTextSize() > min2) {
                        name.setTextSize(TypedValue.COMPLEX_UNIT_PX, name.getTextSize() - 1f);
                    }
                    changed = true;
                }
                return !changed;                             // draw again with the new layout
            }
        });
    }

    private static float textWidth(TextView t) {
        return t.getPaint().measureText(t.getText().toString()) + t.getPaddingLeft() + t.getPaddingRight() + 2f;
    }

    /** About / Lock in the header: one line, only as wide as their text. */
    private Button headerButton(String s) {
        Button b = smallButton(s);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setSingleLine(true);
        return b;
    }

    private LinearLayout row() {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setPadding(0, dp(6), 0, dp(2));
        stackIfWrapped(r, false);
        return r;
    }

    /**
     * Narrow screens or large system fonts (e.g. Huawei P50): when a button in a horizontal row would need
     * more than one line, the row turns vertical and every child takes the full width. With textsToo,
     * plain texts that wrap also trigger it (title row). Checked once, after the first layout.
     */
    private void stackIfWrapped(final LinearLayout r, final boolean textsToo) {
        r.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                if (!r.getViewTreeObserver().isAlive()) return true;
                r.getViewTreeObserver().removeOnPreDrawListener(this);
                if (r.getOrientation() != LinearLayout.HORIZONTAL || r.getChildCount() < 2) return true;
                boolean wrapped = false;
                for (int i = 0; i < r.getChildCount(); i++) {
                    View c = r.getChildAt(i);
                    if (!(c instanceof TextView) || c.getVisibility() == View.GONE) continue;
                    if (!(c instanceof Button) && !textsToo) continue;
                    if (((TextView) c).getLineCount() > 1) wrapped = true;
                }
                if (!wrapped) return true;
                r.setOrientation(LinearLayout.VERTICAL);
                for (int i = 0; i < r.getChildCount(); i++) {
                    View c = r.getChildAt(i);
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                            textsToo ? ViewGroup.LayoutParams.WRAP_CONTENT : ViewGroup.LayoutParams.MATCH_PARENT,
                            c instanceof android.widget.Spinner ? dp(48) : ViewGroup.LayoutParams.WRAP_CONTENT);
                    lp.setMargins(0, i == 0 ? 0 : dp(textsToo ? 0 : 6), 0, 0);
                    c.setLayoutParams(lp);
                }
                return false;   // draw again with the new layout
            }
        });
    }

    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        return lp;
    }

    private LinearLayout.LayoutParams lpMatch() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(5), 0, dp(5));
        return lp;
    }

    private LinearLayout.LayoutParams lpMatchH(int h) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, h);
        lp.setMargins(0, dp(4), 0, dp(4));
        return lp;
    }

    private GradientDrawable round(int fill, int radius, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radius));
        if (stroke != 0) g.setStroke(dp(1), stroke);
        return g;
    }

    private int dp(int x) {
        return (int) (x * getResources().getDisplayMetrics().density + 0.5f);
    }

    /** Password as typed: no trimming (spaces are part of the password). */
    private static char[] chars(EditText e) {
        CharSequence t = e.getText();
        char[] c = new char[t.length()];
        for (int i = 0; i < c.length; i++) c[i] = t.charAt(i);
        return c;
    }

    // Palette of FSS desktop (blue / slate)
    private static int accent() { return Color.rgb(29, 78, 216); }      // #1D4ED8
    private static int soft() { return Color.rgb(219, 234, 254); }       // #DBEAFE
    private static int border() { return Color.rgb(203, 213, 225); }     // #CBD5E1
    private static int navy() { return Color.rgb(15, 23, 42); }         // #0F172A
    private static int ink() { return Color.rgb(30, 41, 59); }          // #1E293B
    private static int muted() { return Color.rgb(100, 116, 139); }     // #64748B
    private static int paper() { return Color.rgb(248, 250, 252); }     // #F8FAFC
    private static int danger() { return Color.rgb(180, 35, 24); }      // #B42318
}