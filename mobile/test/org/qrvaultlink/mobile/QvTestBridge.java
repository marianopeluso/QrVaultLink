package org.qrvaultlink.mobile;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Random;

/** JVM test bridge (not part of the APK): talks to the desktop Python through files. FSS3 password only. */
public final class QvTestBridge {
    static String sha(byte[] d) throws Exception {
        StringBuilder b = new StringBuilder();
        for (byte x : MessageDigest.getInstance("SHA-256").digest(d)) b.append(String.format("%02x", x & 0xff));
        return b.toString();
    }

    public static void main(String[] a) throws Exception {
        switch (a[0]) {
            case "shake": {
                byte[] d = QvCodec.Shake128.digest(a[1].getBytes(StandardCharsets.US_ASCII), Integer.parseInt(a[2]));
                StringBuilder b = new StringBuilder();
                for (byte x : d) b.append(String.format("%02x", x & 0xff));
                System.out.println(b);
                break;
            }
            case "b45": System.out.println(QvCodec.b45encode(a[1].getBytes(StandardCharsets.UTF_8))); break;
            case "policy": System.out.println(String.valueOf(QvCodec.passwordProblem(a[1].toCharArray()))); break;
            case "decode": {     // decode <payloads.b64lines> <password>
                List<String> lines = Files.readAllLines(Paths.get(a[1]));
                QvCodec.Assembler asm = new QvCodec.Assembler();
                int used = 0;
                for (String l : lines) {
                    if (l.isEmpty()) continue;
                    QvCodec.Event ev = asm.add(new String(Base64.getDecoder().decode(l), StandardCharsets.UTF_8));
                    used++;
                    if (ev.type == QvCodec.Event.INVALID) System.out.println("INVALID " + ev.reason);
                    if (ev.type == QvCodec.Event.PART && !ev.fountain) System.out.println("PROGRESS " + ev.have + "/" + ev.total + " missing=" + ev.missing);
                    if (ev.type == QvCodec.Event.COMPLETE || ev.type == QvCodec.Event.TEXT) {
                        QvCodec.Item it = ev.item;
                        String line = "ITEM used=" + used + " alg=" + it.alg + " kind=" + it.kind + " name=" + it.name + " sha=" + sha(it.data);
                        if ("encrypted".equals(it.kind)) {
                            try {
                                Object[] dec = Fss3.decrypt(it.data, a[2]);
                                byte[] plain = (byte[]) dec[1];
                                if ((Integer) dec[0] == Fss3.CONTENT_FILE) {
                                    Object[] nf = Fss3.unpackFile(plain);
                                    line += " -> file " + QvCodec.safeFileName((String) nf[0]) + " " + sha((byte[]) nf[1]);
                                } else line += " -> text " + sha(plain);
                            } catch (Fss3.WrongSecret e) {
                                line += " -> WRONG";
                            }
                        }
                        System.out.println(line);
                    }
                }
                break;
            }
            case "checkblob": {  // checkblob <file>: what Decode / Reveal PNG / Open file would say
                try {
                    QvCodec.checkEncrypted(Files.readAllBytes(Paths.get(a[1])));
                    System.out.println("OK");
                } catch (QvCodec.QvException e) {
                    System.out.println("REFUSED " + e.getMessage());
                }
                break;
            }
            case "encode": {     // encode <single|anim> <N|A> <text|file> <infile> <name> <out> <pw> <frames> <lossPercent>
                String mode = a[1], alg = a[2], kind = a[3];
                byte[] data = Files.readAllBytes(Paths.get(a[4]));
                String name = a[5];
                QvCodec.Content c;
                boolean file = "file".equals(kind);
                if ("N".equals(alg)) c = QvCodec.plainContent(file, name, data);
                else {
                    byte[] blob = file ? Fss3.encryptWithPassword(Fss3.packFile(name, data), Fss3.CONTENT_FILE, a[7])
                            : Fss3.encryptWithPassword(data, Fss3.CONTENT_TEXT, a[7]);
                    c = QvCodec.encryptedContent(alg, blob);
                }
                StringBuilder out = new StringBuilder();
                if ("single".equals(mode)) {
                    String s = QvCodec.singlePart(c);
                    if (s == null) { System.out.println("TOO_LARGE"); return; }
                    out.append(Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8))).append('\n');
                } else {
                    QvCodec.FountainEncoder enc = new QvCodec.FountainEncoder(c);
                    int frames = Integer.parseInt(a[8]), loss = Integer.parseInt(a[9]);
                    Random r = new Random(7);
                    for (int s = 0; s < frames; s++) {
                        String f = enc.frame(s);
                        if (r.nextInt(100) < loss) continue;
                        out.append(Base64.getEncoder().encodeToString(f.getBytes(StandardCharsets.UTF_8))).append('\n');
                    }
                    System.out.println("K " + enc.k);
                }
                Files.write(Paths.get(a[6]), out.toString().getBytes(StandardCharsets.UTF_8));
                System.out.println("OK");
                break;
            }
            default: throw new IllegalArgumentException(a[0]);
        }
    }
}
