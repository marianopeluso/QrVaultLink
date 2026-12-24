# QRVaultLink

**QRVaultLink** is a free and open source program that moves texts and small files through QR codes, with or without a password. It has a desktop program for Windows, Linux and macOS and an Android app. Everything stays on your devices. There are no accounts, no cloud, no telemetry and no network connections.

Encrypted content uses the **FSS3** format of [File Secure Suite 3](https://github.com/marianopeluso/FileSecureSuite), so it also opens in File Secure Suite 3 and [FSS3 Mobile](https://github.com/marianopeluso/FSS-Mobile).

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)
![Android](https://img.shields.io/badge/Android-8.0%2B-green.svg)

> Secret is what you hide. Private is what you choose to reveal. Privacy is the power to selectively reveal oneself to the world. You don't need something to hide to need privacy.
>
> Inspired by Eric Hughes, *A Cypherpunk's Manifesto*, 1993

## What you can do with it

- Pass a note, a password or a small document between a computer and a phone that share no network.
- Keep a paper backup of recovery codes or of a private key protected by a password.
- Send an encrypted message inside an ordinary picture.

## Main features

| | Desktop | Android |
|---|---|---|
| QR codes from a text up to 8 KB or a file up to 100 KB | Yes | Yes |
| Animated QR for larger content, also saved as an MP4 video | Yes | Yes |
| Sets of QR codes for the screen or for print | Yes | Reads them |
| Reading with the webcam or the camera | Yes | Yes |
| Reading from pictures and videos | Yes | Yes |
| Password, your own or generated | Yes | Yes |
| Generated passphrase of 6 words | Yes | No |
| Message or file hidden in a PNG picture | Hides and reveals | Reveals |
| App lock with fingerprint, face or PIN | No | Yes |

An animated QR is a single code that changes several times a second. The receiver can start at any point and does not need to see every frame.

## Before you use it

- **There is no password recovery.** If you lose the password, nobody can recover the content.
- **Without a password, anyone who sees the code can read it.**
- **A QR code can be photographed without your knowledge.** The security of an encrypted code depends on its password. Prefer a generated one.
- **The program does not prove who made a code.** It has no digital signatures.
- **It has not had a formal independent security audit.** See [SECURITY.md](SECURITY.md#review-status).

## Download for Windows

The program is a single file for Windows 10 or 11 (64-bit). You do not need Python and there is nothing to install.

1. Download `qrvaultlink_2_3_1.zip` from the [release of version 2.3.1](https://github.com/marianopeluso/QrVaultLink/releases/tag/v2.3.1).
2. [Verify the download](#verify-the-download).
3. Extract the zip into a folder of its own, on your disk or on a USB drive, and start `QRVaultLink_2_3_1.exe`. The folder must be writable, so avoid `C:\Program Files`.

The executable is not signed with a Windows certificate. Windows SmartScreen or an antivirus program may show a warning. For this reason every release includes a SHA-256 checksum signed with the author's GPG key.

## Download for Android

Android 8.0 or later is required. The app is a preliminary release and has been tested on few phones. Please [tell us your phone model and how it went](https://github.com/marianopeluso/QrVaultLink/issues/new/choose).

1. Download `QRVaultLink_Mobile_0.5.1.apk` from the [release of version 0.5.1](https://github.com/marianopeluso/QrVaultLink/releases/tag/mobile-v0.5.1).
2. [Verify the download](#verify-the-download).
3. Open the APK on the phone. Android asks you to allow the installation from your browser or file manager. If you already have version 0.5.0, install the new one over it.

Google Play Protect may show a warning because the app does not come from the Play Store. This is expected for an app distributed on GitHub. You do not need to turn off Play Protect.

The app asks for the camera only when you scan a code. It has no permission for Internet or storage.

## Verify the download

Each file comes with a SHA-256 checksum (`.sha256`) and the GPG signature of the checksum (`.sha256.asc`).

Use the GPG key published in this repository, [`filesecuresuite.asc`](filesecuresuite.asc). It is the same key used for File Secure Suite. Its fingerprint is:

```
0FD9 7EB8 55F7 C5BB 1048 D424 F204 94B9 FAB5 3C10
```

On Windows, in PowerShell:

```powershell
# 1. The two values must be identical
(Get-FileHash qrvaultlink_2_3_1.zip -Algorithm SHA256).Hash
Get-Content qrvaultlink_2_3_1.zip.sha256

# 2. The signature must be good and the fingerprint must match (requires GnuPG)
gpg --import filesecuresuite.asc
gpg --fingerprint mariano@peluso.me
gpg --verify qrvaultlink_2_3_1.zip.sha256.asc qrvaultlink_2_3_1.zip.sha256
```

On Linux and macOS:

```bash
shasum -a 256 -c QRVaultLink_Mobile_0.5.1.apk.sha256
gpg --import filesecuresuite.asc
gpg --verify QRVaultLink_Mobile_0.5.1.apk.sha256.asc QRVaultLink_Mobile_0.5.1.apk.sha256
```

Use the same commands for the other file, with its name. GnuPG reports a good signature and may add that the key is not certified. This is expected. What matters is that the fingerprint matches.

The official APK is also signed with the same Android certificate as FSS3 Mobile. You can check it with `apksigner verify --print-certs`. Its SHA-256 fingerprint is:

```
05:F3:80:A3:CC:34:0C:EA:32:53:2E:9B:9D:0C:B0:75:8B:A3:9F:0C:0D:0B:4F:BA:17:01:B1:D6:E3:86:87:7F
```

## Run from source

You need Python 3.10 or later and a graphical desktop.

```bash
git clone https://github.com/marianopeluso/QrVaultLink.git
cd QrVaultLink
pip install -r requirements.txt
python QRVaultLink_2_3_1.py
```

| Library | Purpose |
|---|---|
| [PySide6](https://pypi.org/project/PySide6/) | Interface |
| [cryptography](https://pypi.org/project/cryptography/) 44 or later | Encryption |
| [numpy](https://pypi.org/project/numpy/) | Pictures and video frames |
| [zxing-cpp](https://pypi.org/project/zxing-cpp/) | Reading of QR codes, recommended |
| [opencv-python](https://pypi.org/project/opencv-python/) | Webcam and videos, optional |

The program is a single Python file. To build the Android app, see [CONTRIBUTING.md](CONTRIBUTING.md#build-the-android-app).

## Quick start

**Create a QR code**

1. Open **Create QR** and enter a text or choose a file.
2. Choose **Not encrypted** or a password.
3. Press **Create QR codes** on the desktop or **Create QR** on the phone.
4. Show the code to the receiver, print it, or send the picture or the video as a document.
5. Give the password to the receiver through a different and secure channel.

**Read a QR code**

1. On the phone, open **Decode QR** and press **Scan with the camera**. On the desktop, use **Webcam**, or add pictures and videos in **Decode QR**.
2. If the content is protected, enter the password and press **Open**.
3. Read or copy the text, or save the file.

The complete guide is in [DOCUMENTATION.md](DOCUMENTATION.md).

## Send pictures and videos as documents

WhatsApp, other chat apps and social networks compress photos and videos. A compressed QR code may become unreadable, and a message hidden in a PNG picture is lost. Always send them as a **document**.

## Compatibility

| Content | QRVaultLink desktop | QRVaultLink Mobile | File Secure Suite 3 and FSS3 Mobile |
|---|---|---|---|
| QR codes, sets and animated QR | Yes | Yes | No |
| Text of a QR code copied from another reader | Yes | Yes | Yes, if encrypted with a password |
| `.fss3` files and FSS3 messages with a password | Yes | Yes | Yes |
| FSS3 content encrypted with keys | No | No | File Secure Suite 3 only |
| FSS3 messages with attached files | No | No | Yes |
| QR codes of QRVaultLink 1.0 | Yes, except RSA | No | No |

[SonarLink](https://github.com/marianopeluso/SonarLink) 3 uses the same encryption to send messages and small files through sound. QRVaultLink also reads its packets, copied as text.

## Upgrading from version 1.0

Version 2 replaces the command line program and uses a new format.

- Version 2 reads the QR codes of version 1.0 that are not encrypted or are protected with a password. **Version 1.0 cannot read the new ones.**
- QR codes encrypted for a public key (RSA) need version 1.0, still available under the tag [`v1.0`](https://github.com/marianopeluso/QrVaultLink/tree/v1.0).
- Version 2 does not create or use keys.

## Where your data is stored

The desktop program creates its folders next to the program file.

| Folder | Content |
|---|---|
| `qrcodes` | The QR codes and videos you create, one folder for each set |
| `received` | Files and texts you recover, **readable by anyone who can open the folder** |
| `png` | Pictures with hidden content |
| `logs` | Audit log, without contents, file names or passwords |

The Android app saves a text, a file or a QR code only when you choose to, in a folder you pick.

## Documents

| Document | Content |
|---|---|
| [DOCUMENTATION.md](DOCUMENTATION.md) | Complete user guide, desktop and Android |
| [SECURITY.md](SECURITY.md) | What the program protects, its limits, how to report a vulnerability |
| [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md) | QR code, animated QR and PNG formats |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to report problems, contribute and build the two programs |
| [CHANGELOG.md](CHANGELOG.md) | Changes in each release |
| [ATTRIBUTIONS.md](ATTRIBUTIONS.md) | Libraries and licenses |

## Responsible use

QRVaultLink protects private messages and personal data. Use it responsibly, within the law and with respect for the privacy of others. The software is provided as is, without warranty. The author is not liable for how it is used.

## Support the project

You can support the development with a Lightning Network donation.

```
lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhwm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq
```

Questions and ideas are welcome in [Issues](https://github.com/marianopeluso/QrVaultLink/issues).

## License

[MIT License](LICENSE). The libraries used by the two programs are listed in [ATTRIBUTIONS.md](ATTRIBUTIONS.md).
