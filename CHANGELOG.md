# Changelog

All notable changes to QRVaultLink. Dates use the format YYYY-MM-DD. The desktop program and the Android app have separate version numbers.

## Android [0.5.1] - 2026-12-24

### Added

- **Save as .fss3** for content protected with a password. You can save it while it is still encrypted and open it later with **Open an .fss3 file**.
- **Copy as FSS3 text** for the same content, up to 150 KB. The copied text is encrypted. You can keep it in a note or a chat and open it later with **Text of a QR code**.
- Both work for content from QR codes, animated QR and PNG pictures.
- Content protected with a password and scanned with the camera stays in memory for 10 minutes if the app locks, always encrypted. The same applies to an animated QR or a set not yet complete.
- Confirmation before the app discards protected content that was scanned with the camera and not saved or copied

### Changed

- The app no longer locks while the camera is reading new parts of an animated QR or a set.
- **Decode QR** has a clearer order: camera, pictures, video, Reveal PNG, .fss3 file and text. Each note is next to the function it describes.
- **Clear all** in Create QR uses the full width of the page, as in FSS3 Mobile.

The formats have not changed. QR codes, videos and files made with 0.5.0 work with 0.5.1, and the other way round.

## Desktop [2.3.1] - 2026-12-23

First public release of version 2. It is a new program with a graphical interface and replaces the command line tool. **Version 1.0 cannot read the QR codes created with version 2.**

### Added

- **Graphical interface** with the pages Create QR, Decode QR, Webcam, PNG, Audit log and About
- **FSS3 encryption** with a password, the same format as File Secure Suite 3. It uses Argon2id and AES-256-GCM.
- **Generated passwords**: 12 random characters or a passphrase of 6 words, in addition to your own password
- **Three kinds of QR codes**: Screen or webcam, Print or scan, and Animated QR for content up to 100 KB. The program selects the most suitable one.
- **Animated QR** shown on the screen and saved as an MP4 video
- **Reading from many sources**: pictures, scans, photos, folders, videos and the webcam. The parts of a set can be added in any order.
- **Reading of the text of a QR code** copied from another app, of FSS3 messages, of `.fss3` files and of SonarLink packets
- Option to save an `.fss3` file with the same content and password as the QR codes
- **PNG page** to hide an encrypted message or file in a picture, and to reveal it
- Short texts without a password can be read by any phone camera
- Drag and drop of files, folders, pictures and videos
- **Clear all** on every page, with a note about what it clears
- Audit log without contents, file names or passwords

### Changed

- Encrypted content uses FSS3 in place of FSS1.
- QR codes hold more data, because their content is written in Base45.
- A private key in PEM format is accepted only if it has its own password.
- Created and received files never overwrite existing ones. Their names contain the date and time.
- Python 3.10 or later and `cryptography` 44 or later are required to run from source.

### Removed

- The command line menu
- Encryption with RSA keys. QRVaultLink no longer creates or uses keys.
- The `qrcode`, `colorama` and `pyzbar` dependencies

### Upgrade notes

- QR codes of version 1.0 can still be read if they are not encrypted or are protected with a password.
- QR codes of version 1.0 encrypted for a public key need version 1.0, available under the tag `v1.0`.

## Android [0.5.0] - 2026-12-23

First public release of QRVaultLink Mobile. It is a preliminary release.

### Added

- **Create QR** from a text up to 8 KB or a file up to 100 KB, with or without a password. The result is a QR code or an animated QR, saved or shared as a picture or a video.
- **Decode QR** with the camera, from pictures and from videos. It reads single codes, sets made on the desktop and animated QR.
- **Reveal PNG** to open content hidden in a picture by the desktop program
- Reading of `.fss3` files, FSS3 messages, SonarLink packets and the text of QR codes read with another app
- Files shared from a chat with Share or Open with
- App lock with fingerprint, face or PIN, required to use the app
- Screenshots and screen recording blocked
- Copied texts and passwords removed from the clipboard after 15 seconds
- No Internet permission

## [1.0] - 2025-12

Command line program for encrypted QR codes with the FSS1 format, a password or an RSA key. Available under the tag [`v1.0`](https://github.com/marianopeluso/QrVaultLink/tree/v1.0).
