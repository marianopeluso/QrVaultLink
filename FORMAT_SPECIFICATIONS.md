# Format specifications

This document describes what QRVaultLink writes into QR codes, videos and pictures, so that the data can be checked or decoded without the program. It applies to QRVaultLink 2.3.1 for the desktop and QRVaultLink Mobile 0.5.0. Differences between the two are indicated.

1. [FSS3 container (password mode)](#1-fss3-container-password-mode)
2. [Readable QR](#2-readable-qr)
3. [QR part (single code or set)](#3-qr-part-single-code-or-set)
4. [Animated QR (fountain code)](#4-animated-qr-fountain-code)
5. [Base45](#5-base45)
6. [Profiles and limits](#6-profiles-and-limits)
7. [PNG hiding format](#7-png-hiding-format)
8. [QRVaultLink 1.0 codes](#8-qrvaultlink-10-codes)

---

## 1. FSS3 container (password mode)

Encrypted content is an FSS3 container of File Secure Suite 3 in **password mode**, unchanged. The complete format is in the [FSS3 specification](https://github.com/marianopeluso/FileSecureSuite/blob/main/FORMAT_SPECIFICATIONS.md).

```
header  59 bytes, big-endian
        magic "FSS3" (4) | version 0x01 (1) | mode 0x01 password (1)
        | suite 0x01 Argon2id / HKDF-SHA-256 / AES-256-GCM (1)
        | content type: 0x01 text (UTF-8), 0x02 file (name 0x00 content) (1)
        | password kind: 0x01 free, 0x02 generated passphrase (1)
        | Argon2id memory KiB (4) = 65536 | passes (1) = 3 | lanes (1) = 4
        | salt (16) | check value (16) | nonce (12)
body    AES-256-GCM ciphertext + 16-byte tag
```

- `IKM = Argon2id(password, salt, 64 MiB, 3 passes, 4 lanes, 32 bytes)`. The password is normalised to Unicode NFC. A generated passphrase is also converted to lower case, with single hyphens between the words.
- The AES key (32 bytes) and the check value (16 bytes) are two independent HKDF-SHA-256 outputs of `IKM` with the same salt and `info = "FSS3" ‖ length of label (1 byte) ‖ label ‖ first 8 header bytes`, with the labels `aes-256-gcm key` and `check value`.
- The check value is compared in constant time before decryption, so a wrong password is reported as such. Damaged data fails the GCM tag. The whole header is the GCM associated data. The overhead is 75 bytes.
- When opening, the parameters are accepted only within the File Secure Suite 3 limits (memory 19–128 MiB, 2–6 passes, 1–4 lanes). Containers in *Keys* mode, or holding a key or a message with attachments, are recognised and the program asks to open them in File Secure Suite 3.

A **file** is carried as `name` NUL `content` (content type 0x02) and a **text** as UTF-8 (0x01). The name of an encrypted file is therefore only inside the encryption.

---

## 2. Readable QR

A short **plain text** (not encrypted) may be written as one ordinary QR code with no header at all, so that any phone camera reads it: up to 900 bytes (webcam profile) or 2,600 bytes (dense profile, desktop only). When reading, a QR without a QRVaultLink header is treated as such a text.

---

## 3. QR part (single code or set)

Every other code carries one JSON header line, a newline, then a slice of the data:

```
{"q":2,"id":"<8 hex>","i":<part>,"t":<total>,"a":"N|A","h":"<16 hex>","e":"b45"[,"k":"t|f","n":"<name>","c":0|1]}\n<Base45 slice>
```

| Field | Meaning |
|---|---|
| `q` | 2 (QRVaultLink 2) |
| `id` | set identifier, 8 random hex digits |
| `i`, `t` | part number (from 1) and total parts |
| `a` | `N` not encrypted, `A` FSS3 with a password. Unpublished versions up to 2.1.6 also wrote `A` with an FSS2 container and `R` for a public key. They are recognised but not opened |
| `h` | first 16 hex digits of SHA-256 of the whole reassembled data |
| `e` | `b45`: every part carries its own slice of bytes in Base45. Without `e` (versions 2.0.0 to 2.0.2) the slices form one Base64 text |
| `k`, `n`, `c` | only when not encrypted: text or file, the file name, gzip compression (1) or not (0) |

The header is written in byte mode and the Base45 body in the alphanumeric mode of the QR code. The reader collects parts by `id` in any order. When all `t` parts are present it joins the data and checks `h`. Then:
- with `A` it checks that the data is an FSS3 container in password mode that holds a text or a file
- with `N` it decompresses the data if `c` is 1, up to 256 KB, and returns the text or the named file

Only the desktop program creates sets of more than one part. The Android app reads them.

### Text copied from another reader

Both programs also accept the text of the codes, pasted by the user. Some readers change it, for example by joining the header and the body in one line or by replacing quotes and spaces. The program tries to restore the original text, and accepts the result only if it matches `h`.

---

## 4. Animated QR (fountain code)

One code on screen that changes several times a second. The data (length `L`) is cut into `K` pieces of equal size (zero-padded). Frame `s` carries:
- for `s < K`, piece `s`
- after that, the XOR of the pieces whose bits are set in a mask derived from `SHAKE-128("QVF|<id>|<s>")` (`ceil(K/8)` bytes, big-endian, low `K` bits). If the mask is empty, the frame carries piece `s mod K`.

```
{"q":2,"f":1,"id":"<8 hex>","i":<s>,"t":<K>,"L":<length>,"a":"N|A","h":"<16 hex>","e":"b45"[,"k","n","c"]}\n<Base45 piece>
```

The receiver collects frames in any order and solves the pieces by elimination over GF(2): about `K` useful frames are enough, so missed or blurred frames do not matter. The result is checked with `h` and handled as in section 3. Videos are MP4 at 5 frames per second. The desktop program uses the `mp4v` codec and the Android app uses H.264.

---

## 5. Base45

RFC 9285, alphabet `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:`. Two bytes become three characters (`n = b0·256 + b1`, written as `c + d·45 + e·2025`, characters `c d e`), a final single byte becomes two. A Base45 body may start or end with a space.

---

## 6. Profiles and limits

The interface shows the profiles as Screen or webcam, Print or scan, and Animated QR.

| Profile | Data bytes per code | Error correction | Max QR version | Content limit |
|---|---|---|---|---|
| webcam | 900 | M (15 %) | 26 | 8 KB |
| dense | 2,700 | L (7 %) | 40 | 8 KB |
| animated | 600 per frame | M (15 %) | 24 | 100 KB |

| Reading limit | Value |
|---|---|
| Parts in a set | 120 |
| Characters in one part body | 4,400 |
| Reassembled data | 300 KB |
| Decompressed data | 256 KB |
| Pieces of an animated QR | 400 |

---

## 7. PNG hiding format

The hidden content (an FSS3 password container) is written into the least significant bit of the **red, green and blue** values of the picture. The alpha channel is never touched. The picture is first converted to 8-bit RGB or RGBA, and the result is always saved as PNG.

```
header  42 bytes  struct '>4sBBI32s'
        magic "QVP1" | version 1 | flags 0 | length of the hidden data | SHA-256 of the hidden data
```

With the colour values taken in order (row by row, R G B per pixel) as one array of `N` values:
1. the 336 header bits go into the LSB of values `0 … 335`
2. with `B = 8 × length`, `step = (N − 336) // B`
3. bit `k` of the hidden data goes into the LSB of value `336 + k × step`, so the bits are spread over the whole picture

Bits are taken most significant first. Reading reverses the steps and checks magic, version, length and SHA-256. Capacity is about 3 bits per pixel. The hidden data is at most 2 MB. Cover pictures can have up to 40 megapixels and 80 MB. Converting, resizing, editing or sending the picture as a compressed photo destroys the hidden data.

---

## 8. QRVaultLink 1.0 codes

Parts with the 1.0 header (`{"id","i","t","n","a","checksum","c"}` + FSS1 data) are still read by the desktop program, so old paper backups stay usable. The Android app recognises them and asks to use the desktop program.

- `a` = `NONE`: the file is returned as it is
- `a` = `AES`: the FSS1 password container is opened, with this layout
  `"FSS1" | version 1 | hash length (4) = 32 | SHA-256 of the plaintext (32) | salt (16) | nonce (12) | AES-256-GCM ciphertext + tag`,
  with the key from PBKDF2-HMAC-SHA256 (600,000 iterations). The plaintext hash is checked
- `a` = `RSA` (encrypted for a public key): recognised but not opened. These codes need QRVaultLink 1.0

New content is never written in this format.
