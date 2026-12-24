#!/usr/bin/env bash
# Builds QRVaultLink Mobile from source, without Gradle or Android Studio.
# The result is an UNSIGNED APK. Official releases are signed by the author with a
# key that is not in this repository.
#
# Requirements
#   JDK 21                          JDK=/path/to/jdk
#   android.jar for API 34          ANDROID_JAR=/path/to/android.jar
#   aapt2, d8, zipalign             BUILD_TOOLS=/path/to/android-sdk/build-tools/34.0.0
#                                   or set AAPT2, D8 and ZIPALIGN separately
#
# Example
#   JDK=$HOME/jdk-21 \
#   ANDROID_JAR=$HOME/android-sdk/platforms/android-34/android.jar \
#   BUILD_TOOLS=$HOME/android-sdk/build-tools/34.0.0 \
#   ./build.sh
set -euo pipefail
cd "$(dirname "$0")"

: "${JDK:?set JDK=/path/to/jdk}"
: "${ANDROID_JAR:?set ANDROID_JAR=/path/to/android.jar}"
BUILD_TOOLS="${BUILD_TOOLS:-}"
AAPT2="${AAPT2:-${BUILD_TOOLS:+$BUILD_TOOLS/aapt2}}"
D8="${D8:-${BUILD_TOOLS:+$BUILD_TOOLS/d8}}"
ZIPALIGN="${ZIPALIGN:-${BUILD_TOOLS:+$BUILD_TOOLS/zipalign}}"
: "${AAPT2:?set AAPT2 or BUILD_TOOLS}" "${D8:?set D8 or BUILD_TOOLS}" "${ZIPALIGN:?set ZIPALIGN or BUILD_TOOLS}"

VERSION_NAME=0.5.1; VERSION_CODE=36
OUT=build; BC="$OUT/bouncycastle-b6f84e2"; ZX="$OUT/zxing-core-3.5.3"
rm -rf "$OUT"; mkdir -p "$OUT/res" "$OUT/gen" "$OUT/bc" "$OUT/classes" "$OUT/dex"

echo ">> resources"
"$AAPT2" compile --dir res -o "$OUT/res"
"$AAPT2" link -I "$ANDROID_JAR" --manifest AndroidManifest.xml -o "$OUT/base.apk" \
  --java "$OUT/gen" --min-sdk-version 26 --target-sdk-version 34 \
  --version-code $VERSION_CODE --version-name $VERSION_NAME "$OUT"/res/*.flat

echo ">> Bouncy Castle (Argon2id and HKDF)"
unzip -q third_party/bouncycastle-b6f84e2.zip -d "$OUT"
unzip -q third_party/zxing-core-3.5.3.zip -d "$OUT"
find "$BC" -name '*.java' > "$OUT/bc.txt"
"$JDK/bin/javac" -nowarn -proc:none -encoding UTF-8 -d "$OUT/bc" @"$OUT/bc.txt"
(cd "$OUT/bc" && "$JDK/bin/jar" cf ../bc.jar org)

echo ">> app and ZXing"
find src "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
"$JDK/bin/javac" -nowarn -Xlint:-options --release 8 -implicit:class \
  -classpath "$ANDROID_JAR:$OUT/bc.jar" -sourcepath "src:$ZX" -encoding UTF-8 \
  -d "$OUT/classes" @"$OUT/sources.txt"

echo ">> dex"
"$D8" --release --min-api 26 --lib "$ANDROID_JAR" --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class') "$OUT/bc.jar"

echo ">> APK"
cp "$OUT/base.apk" "$OUT/unaligned.apk"
(cd "$OUT/dex" && "$JDK/bin/jar" uf ../unaligned.apk classes.dex)
APK="QRVaultLink_Mobile_${VERSION_NAME}_unsigned.apk"
"$ZIPALIGN" -f 4 "$OUT/unaligned.apk" "$APK"
echo "OK: $APK (unsigned)"
