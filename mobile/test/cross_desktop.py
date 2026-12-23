"""Cross test: QRVaultLink Mobile (Java codec + FSS3) <-> QRVaultLink desktop (Python).
Usage: python3 cross_desktop.py QRVaultLink_2_3_1.py <classpath> [QRVaultLink_2_1_6.py for codes of older versions]"""
import os, sys, subprocess, base64, hashlib, random, tempfile, shutil, importlib.util
DESKTOP = sys.argv[1]; CP = sys.argv[2]; OLD = sys.argv[3] if len(sys.argv) > 3 else None
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
work = tempfile.mkdtemp(prefix='qvx_')
def load(path, tag):
    shutil.copy(path, f'{work}/{tag}.py')
    spec = importlib.util.spec_from_file_location(tag, f'{work}/{tag}.py'); m = importlib.util.module_from_spec(spec)
    sys.modules[tag] = m; spec.loader.exec_module(m); return m
qv = load(DESKTOP, 'qv')
J = ['java', '-cp', CP, 'org.qrvaultlink.mobile.QvTestBridge']
def jrun(args):
    r = subprocess.run(J + args, capture_output=True, text=True)
    if r.returncode: print(r.stderr[-800:])
    return r.stdout.splitlines()
ok = bad = 0
def check(c, m, info=''):
    global ok, bad
    if c: ok += 1; print('PASS', m)
    else: bad += 1; print('FAIL', m, info)
sha = lambda b: hashlib.sha256(b).hexdigest()
PW = 'Zx9!kQ2#mW7$pL4'

for inp, n in (('QVF|a1b2c3d4|171', 22), ('x' * 400, 300), ('', 5)):
    check(jrun(['shake', inp, str(n)])[0] == hashlib.shake_128(inp.encode()).hexdigest(n), f'SHAKE-128 {len(inp)}B->{n}B')
check(jrun(['b45', 'Hello!!'])[0] == '%69 VD92EX0', 'Base45 RFC vector')
check(jrun(['policy', 'short'])[0] != 'null' and jrun(['policy', PW])[0] == 'null', 'password policy 12-128 (FSS3)')

def write_payloads(path, payloads):
    open(path, 'w').write(''.join(base64.b64encode(p.encode('utf-8')).decode() + '\n' for p in payloads))
def jdecode(payloads, tag, pw=PW):
    p = f'{work}/{tag}.txt'; write_payloads(p, payloads)
    return jrun(['decode', p, pw])

# desktop -> phone
t = 'Wi-Fi: Casa-5G / pass Qw8#rT2! àèìòù'
out = jdecode(qv.prepare_content('text', t.encode(), '', 'N', 'webcam', readable=True)['parts'], 'r1')
check(any('kind=text' in l and sha(t.encode()) in l for l in out), 'desktop readable text -> phone', out)
p = qv.prepare_content('text', b'short secret', '', 'A', 'webcam', password=PW)
out = jdecode(p['parts'], 's1')
check(len(p['parts']) == 1 and any('-> text ' + sha(b'short secret') in l for l in out), 'desktop single FSS3 text -> phone', out)
out = jdecode(p['parts'], 's1w', pw='Wrong-password-123')
check(any('-> WRONG' in l for l in out), 'wrong password refused on the phone', out)
pp = qv.generate_passphrase()
p = qv.prepare_content('text', b'passphrase secret', '', 'A', 'webcam', password=pp, password_kind=qv.PASSWORD_PASSPHRASE)
out = jdecode(p['parts'], 's2', pw='  ' + pp.upper().replace(' ', '   ') + ' ')
check(any('-> text ' + sha(b'passphrase secret') in l for l in out), 'desktop passphrase item -> phone (typed uppercase, extra spaces)', out)
D = os.urandom(6000)
p = qv.prepare_content('file', D, 'Bilancio 2026.pdf', 'A', 'webcam', password=PW)
parts = p['parts'][:]; random.Random(1).shuffle(parts)
out = jdecode(parts, 'm1')
prog = [l for l in out if l.startswith('PROGRESS')]
check(len(p['parts']) > 3 and any('-> file Bilancio 2026.pdf ' + sha(D) in l for l in out), f'desktop multi-QR FSS3 file ({len(p["parts"])} parts, shuffled) -> phone', out)
check(len(prog) == len(parts) - 1 and prog[0].startswith(f'PROGRESS 1/{len(parts)}'), 'phone shows parts read / missing', prog[:2])
DN = ('testo ripetuto ' * 400).encode()
p = qv.prepare_content('file', DN, 'note.txt', 'N', 'dense')
out = jdecode(p['parts'], 'm2')
check(any('alg=N kind=file name=note.txt sha=' + sha(DN) in l for l in out), 'desktop plain gzip file -> phone', out)
for size, alg, loss in ((100 * 1024, 'A', 0.3), (30000, 'N', 0.2)):
    D = os.urandom(size)
    name = 'Relazione tecnica àèìòù "finale".dat' if alg == 'N' else 'video.mp4'
    pa = qv.prepare_content('file', D, name, alg, 'animated', password=PW)
    enc = pa['encoder']; rnd = random.Random(size)
    frames = [enc.frame_text(s) for s in range(enc.k * 3) if rnd.random() >= loss]
    out = jdecode(frames, f'a{alg}')
    item = [l for l in out if l.startswith('ITEM')]
    good = item and ((alg == 'N' and f'name={qv.transfer_name(name)} sha={sha(D)}' in item[0]) or (alg != 'N' and sha(D) in item[0]))
    used = int(item[0].split('used=')[1].split()[0]) if item else -1
    check(good and used <= enc.k + 10, f'desktop animated {alg} {size // 1024} KB, {int(loss*100)} % lost -> phone (K={enc.k}, frames used {used})', out[-2:])

# phone -> desktop
def pdecode(lines_file):
    asm = qv.Assembler(); used = 0
    for l in open(lines_file).read().split():
        used += 1; asm.add(base64.b64decode(l).decode('utf-8'))
        if asm.items: break
    return asm, used
for alg in ('N', 'A'):
    f = work + '/in.txt'; open(f, 'w', encoding='utf-8').write('Messaggio dal telefono ✓ ' + alg)
    o = work + f'/single{alg}.txt'
    out = jrun(['encode', 'single', alg, 'text', f, '', o, PW, '0', '0'])
    asm, _ = pdecode(o)
    it = asm.items[0] if asm.items else None
    got = it and (it['data'] if alg == 'N' else qv.decrypt_item(it, password=PW)['data'])
    check(got == ('Messaggio dal telefono ✓ ' + alg).encode(), f'phone single {alg} text -> desktop', out)
for alg, size, loss in (('A', 100 * 1024, 30), ('N', 25000, 20)):
    D = os.urandom(size) if alg != 'N' else (b'phone plain ' * (size // 12))
    f = work + '/in.bin'; open(f, 'wb').write(D)
    o = work + f'/anim{alg}.txt'
    out = jrun(['encode', 'anim', alg, 'file', f, 'Foto 2026.jpg', o, PW, '2000', str(loss)])
    k = int(out[0].split()[1])
    asm, used = pdecode(o)
    it = asm.items[0] if asm.items else None
    res = it and (qv.decrypt_item(it, password=PW) if alg != 'N' else it)
    check(res and res['data'] == D and res['name'] == 'Foto 2026.jpg' and used <= k + 10,
          f'phone animated {alg} {size // 1024} KB, {loss} % lost -> desktop (K={k}, frames used {used})', out)
for alg in ('N', 'A'):
    D = b'small file from the phone ' * 12
    f = work + '/small.bin'; open(f, 'wb').write(D)
    o = work + f'/sf{alg}.txt'
    out = jrun(['encode', 'single', alg, 'file', f, 'nota breve.txt', o, PW, '0', '0'])
    asm, _ = pdecode(o)
    it = asm.items[0] if asm.items else None
    res = it and (qv.decrypt_item(it, password=PW) if alg != 'N' else it)
    check(out and out[-1] == 'OK' and res and res['data'] == D and res['name'] == 'nota breve.txt',
          f'phone single QR {alg} small file -> desktop', out)
    out = jdecode([base64.b64decode(l).decode() for l in open(o).read().split()], f'sfp{alg}')
    check(any('nota breve.txt' in l and sha(D) in l for l in out), f'phone single QR {alg} small file -> phone', out)
o = work + '/animA.txt'
frame = base64.b64decode(open(o).read().split()[0]).decode()
img = qv.render_qr_image(frame, 'M', 4, '', mask=2)
png = work + '/f.png'; open(png, 'wb').write(qv.image_png_bytes(img))
check(qv.decode_picture(png) == [frame], 'phone frame fits a QR the desktop reads')

# encrypted files / Reveal PNG blobs
b = work + '/blob.bin'
open(b, 'wb').write(qv.fss3_encrypt(b'x', qv.CONTENT_TEXT, PW)); check(jrun(['checkblob', b]) == ['OK'], 'FSS3 text container accepted')
open(b, 'wb').write(b'FSS2' + bytes(80)); r = jrun(['checkblob', b]); check(r and 'FSS2' in r[0], 'FSS2 container explained', r)
c = bytearray(qv.fss3_encrypt(b'x', qv.CONTENT_TEXT, PW)); c[5] = 2
open(b, 'wb').write(bytes(c)); r = jrun(['checkblob', b]); check(r and 'encrypted with keys' in r[0], 'FSS3 keys container explained', r)

# legacy items made by QRVaultLink 2.1.6 / 0.3.2 (FSS2 password and RSA)
if OLD:
    old = load(OLD, 'qvold')
    p = old.prepare_content('text', b'old', '', 'A', 'webcam', password=PW)
    out = jdecode(p['parts'], 'l1'); check(any(l.startswith('INVALID') and 'FSS2' in l for l in out), 'legacy FSS2 password QR explained', out)
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(65537, 4096)
    try:
        p = old.prepare_content('text', b'old', '', 'R', 'webcam', public_key=k.public_key())
        out = jdecode(p['parts'], 'l2'); check(any(l.startswith('INVALID') and 'public key' in l for l in out), 'legacy RSA QR explained', out)
    except Exception as e:
        print('skip RSA legacy:', e)
print(f'\n{ok}/{ok + bad} passed')
shutil.rmtree(work, ignore_errors=True)
