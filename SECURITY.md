# Security

## Supported versions

Only the latest release of each program receives security fixes.

| Version | Supported |
|---|---|
| Desktop 2.3.1 | Yes |
| Android 0.5.1 | Yes |
| 1.0 | No |

## Report a vulnerability

Please do not open a public issue for a security problem. Use the **Security** tab of this repository and choose **Report a vulnerability**. The report is visible only to the author until a fix is ready.

Include the version, the operating system or phone model, and the steps to reproduce the problem. Never include real passwords or private content.

## Review status

QRVaultLink has not had a formal independent security audit. The algorithms are established, but the FSS3 format that combines them is new.

The password engine passes the official test vectors of FSS3. The desktop program and the Android app were tested against each other and against File Secure Suite 3.5.0, FSS3 Mobile and SonarLink, with texts, files, international characters, wrong passwords and altered data.

## Encryption

QRVaultLink uses the password mode of the FSS3 format.

| Purpose | Algorithm |
|---|---|
| Key from the password | Argon2id with 64 MiB of memory, 3 passes and 4 lanes |
| Separate keys and check value | HKDF-SHA-256 |
| Encryption and integrity | AES-256-GCM |
| Integrity of a set or a hidden content | SHA-256 |

Each encryption uses a new random salt and a new random nonce. The complete format is in the [FSS3 specification](https://github.com/marianopeluso/FileSecureSuite/blob/main/FORMAT_SPECIFICATIONS.md). The formats of the QR codes and of the PNG pictures are in [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md).

QRVaultLink does not use public key cryptography. AES-256 keeps a wide margin against known quantum attacks.

QR codes of version 1.0 use PBKDF2 with 600,000 iterations and AES-256-GCM. The desktop program only reads them.

## What the program protects

- **Confidentiality.** Encrypted content can be read only with the password.
- **Integrity.** If the encrypted content is changed or damaged, the program refuses to open it.
- **File name.** It is encrypted together with the content.
- **Private keys.** A private key in PEM format without its own password is refused.

## What the program does not protect

- **Content without a password.** Anyone who sees the code can read it.
- **A weak or shared password.** Anyone can photograph an encrypted code and try passwords on another computer. Argon2id makes every attempt slow, but the strength of the password decides. The strength shown by the program is only an estimate.
- **The identity of the sender.** There are no digital signatures. Anyone who knows the password can create valid content.
- **The existence of the content.** A QR code is visible, and so are its size and the number of codes. Content hidden in a PNG picture escapes a casual look but not a statistical analysis.
- **An infected device.** Malware can read what is on the screen or typed on the keyboard.
- **Saved and shared content.** Recovered files and texts are no longer encrypted.
- **The names of the created files.** The folder and the pictures of a set carry the name of the original file. Rename them if the name must stay private.
- **Dangerous files.** QRVaultLink refuses programs and scripts, but it does not scan for viruses. Open only files you expected.

## Protection on the computer

- Folders and files are created with permissions for the current user only. On Windows, an access list allows only the current user and the system.
- Links are refused and existing files are never overwritten.
- Everything read from a code, a picture or a video has a size limit, and the Argon2id parameters must be within fixed limits.
- Copied texts and generated passwords are removed from the clipboard after 15 seconds.
- The audit log contains date, operation, type and result. It does not contain contents, file names, paths or passwords.
- Images from the webcam are never saved.

## Protection on the phone

- The app has no Internet permission. It asks for the camera only when you scan a code, and camera images are never saved.
- The app saves texts and files only when you ask it to, and it never saves passwords. When you share a file or a QR code, Android receives a temporary copy that is deleted when the app locks or starts again.
- The app opens only with fingerprint, face or PIN. It locks after 2, 3 or 5 minutes without use, or that long after you leave it. While a file picker or the share menu is open, the delay is at least 3 minutes. The delay starts again when the camera reads a new part of a set or an animated QR.
- Locking clears everything in the app, with one exception. Content protected with a password and scanned with the camera, or the parts of it already read, stays in memory for 10 minutes. It is always encrypted and is never written to storage. Content without a password and opened content are cleared at once.
- Screenshots and screen recording are blocked, and the recent apps screen shows no preview.
- Copied texts and passwords are removed from the clipboard after 15 seconds, or when the app locks. Android 13 and later do not show their preview. A keyboard with its own clipboard history may keep a copy, and Android may not run the removal if the app is closed by force.
- App data is excluded from cloud backup and from the transfer to a new phone.

Python, Java and Android do not guarantee that passwords and texts are removed from memory immediately.

## Good practice

1. Use a generated password or passphrase, or a long one that you do not use elsewhere.
2. Send the password through a different channel from the QR code.
3. Send pictures and videos as documents.
4. Delete the files in `received` when you no longer need them.
5. Install only files that you have verified. See [README.md](README.md#verify-the-download).
