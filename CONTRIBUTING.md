# Contributing

Reports, ideas and pull requests are welcome. The project has a single maintainer, so a reply may take some time.

For a **vulnerability**, follow the private procedure in [SECURITY.md](SECURITY.md#report-a-vulnerability) and do not open a public issue.

## Tell us about your phone

The Android app has been tested on few phones, so this is a very useful contribution. Open a [device report](https://github.com/marianopeluso/QrVaultLink/issues/new/choose) with the phone model, the Android version and what you tried. A short "everything works" is useful too.

## Report a problem

Include the following information.

- The version, shown in the side menu on the desktop and in About on the phone
- The operating system or the phone model
- How the codes were made and how they were read, for example from a screen, on paper, with a photo or with the webcam
- What you expected and what happened

**Never include real passwords, private messages or personal files.** Use invented content to reproduce the problem.

## Structure

| Path | Content |
|---|---|
| `QRVaultLink_2_3_1.py` | Desktop program, with the FSS3 password engine |
| `mobile/src/.../MainActivity.java` | Interface of the Android app |
| `mobile/src/.../ScanActivity.java` | Camera |
| `mobile/src/.../Fss3.java` | Encryption, password mode of the FSS3 format |
| `mobile/src/.../QvCodec.java` | QR code formats, sets and animated QR |
| `mobile/src/.../Eco.java` | Text of QR codes and SonarLink packets |
| `mobile/src/.../PngStego.java` | Content hidden in PNG pictures |
| `mobile/third_party` | Sources of Bouncy Castle and ZXing, opened by the build script |
| `mobile/test` | Checks between the desktop program and the app |

The Bouncy Castle files are unmodified copies from commit [`b6f84e2`](https://github.com/bcgit/bc-java/tree/b6f84e2d1e39666f0c9927b9ed7c6ffa3353a4cb) of [bcgit/bc-java](https://github.com/bcgit/bc-java). Only the files needed for Argon2id and HKDF are included.

## Rules for the code

- **Do not weaken security defaults.** State clearly in the pull request any change to algorithms, parameters or limits.
- **Keep the formats compatible.** The desktop program and the app must read each other's codes. If you change one, change and test the other.
- **Keep the FSS3 engine identical** to the one of File Secure Suite 3.
- **Preserve access to existing codes.** The desktop program must still read the codes of version 1.0.
- **Do not add keys.** QRVaultLink encrypts only with a password. Keys belong to File Secure Suite.
- **Do not add network access, permissions or libraries** without discussing it first.
- **Never log secrets.** Contents, passwords, file names and paths must not appear in the log.
- **Write simple interface texts.** Use short sentences and plain words, and tell the user what to do next.

## Before you submit

1. Compile the desktop file with `python -m py_compile QRVaultLink_2_3_1.py`.
2. Create and read a text and a file, with and without a password, also as an animated QR.
3. Check that a wrong password and an altered code are refused.
4. Test the exchange between the desktop program and the phone in both directions.
5. Update [CHANGELOG.md](CHANGELOG.md) and the documents affected by the change.

Keep each pull request focused on a single change and explain what it does and why.

## Build the Windows executable

PyInstaller builds a Windows executable only on Windows. Use a clean virtual environment.

```
pip install -r requirements.txt pyinstaller
pyinstaller --onefile --windowed --name QRVaultLink_2_3_1 QRVaultLink_2_3_1.py
```

The result is `dist\QRVaultLink_2_3_1.exe`. Before you distribute it, create and read a QR code from a picture, from a video and with the webcam.

## Build the Android app

The app is built with one script, without Gradle or Android Studio. You need JDK 21, `android.jar` for API 34 and the Android build tools (`aapt2`, `d8`, `zipalign`).

```bash
cd mobile
JDK=/path/to/jdk-21 \
ANDROID_JAR=/path/to/android-sdk/platforms/android-34/android.jar \
BUILD_TOOLS=/path/to/android-sdk/build-tools/34.0.0 \
bash build.sh
```

The result is an unsigned APK. Sign it with a key of your own before you install it. Android does not install it over the official app, because the signature is different.

Do not commit executables, APK files or checksums. They belong to the Releases page.

## Versions

The desktop program and the Android app have separate version numbers. A release that contains the desktop program is named after it, for example `v2.3.1`. A release with only the app is named, for example, `mobile-v0.5.1`.

## License

By contributing you agree that your contribution is released under the [MIT License](LICENSE).
