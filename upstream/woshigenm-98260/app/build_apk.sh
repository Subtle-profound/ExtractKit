#!/bin/sh
# Build the CVE-2026-98260 root app APK.
#
#   sh app/build_apk.sh
#
# Defaults target this machine: SDK /opt/android-sdk, build-tools 37.0.0,
# platform android-37.0, system JDK, Android debug keystore.
set -eu

APP=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$APP/.." && pwd)
SDK=${SDK:-/opt/android-sdk}
BUILD_TOOLS=${BUILD_TOOLS:-$SDK/build-tools/37.0.0}
ANDROID_JAR=${ANDROID_JAR:-$SDK/platforms/android-37.0/android.jar}
NDK=${ANDROID_NDK_HOME:-/opt/android-ndk-r29}
DEPS=${APP_DEPS:-$HOME/.local/share/android-cve-env/cve98260-app}
KEYSTORE=${KEYSTORE:-$HOME/.android/debug.keystore}
KS_ALIAS=${KS_ALIAS:-androiddebugkey}
KS_PASS=${KS_PASS:-android}
KEY_PASS=${KEY_PASS:-android}
OUT=${OUT:-$APP/CVE98260Root.apk}
BUILD=${APP_BUILD:-$DEPS/build}

command -v javac >/dev/null 2>&1 || { echo "javac not found" >&2; exit 1; }
command -v jar >/dev/null 2>&1 || { echo "jar not found" >&2; exit 1; }
[ -x "$BUILD_TOOLS/aapt2" ] || { echo "aapt2 missing: $BUILD_TOOLS/aapt2" >&2; exit 1; }
[ -r "$ANDROID_JAR" ] || { echo "android.jar missing: $ANDROID_JAR" >&2; exit 1; }
[ -r "$KEYSTORE" ] || { echo "keystore missing: $KEYSTORE" >&2; exit 1; }
[ -d "$DEPS/libs" ] || { echo "app deps missing: $DEPS/libs" >&2; exit 1; }

ANDROID_NDK_HOME=$NDK sh "$APP/native/build_native.sh"

rm -rf "$BUILD"
mkdir -p "$BUILD/classes" "$BUILD/dex"

"$BUILD_TOOLS/aapt2" compile --dir "$APP/res" -o "$BUILD/res.zip"
"$BUILD_TOOLS/aapt2" link -o "$BUILD/base.apk" -I "$ANDROID_JAR" \
    --manifest "$APP/AndroidManifest.xml" \
    --min-sdk-version 30 --target-sdk-version 37 \
    -R "$BUILD/res.zip"

javac -source 17 -target 17 -encoding UTF-8 \
    -classpath "$ANDROID_JAR:$DEPS/libs/*" \
    -d "$BUILD/classes" $(find "$APP/src" -name '*.java' -print)
jar cf "$BUILD/app.jar" -C "$BUILD/classes" .

"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" \
    --min-api 30 --output "$BUILD/dex" \
    "$BUILD/app.jar" \
    "$DEPS/libs/shizuku-api.jar" "$DEPS/libs/shizuku-aidl.jar" \
    "$DEPS/libs/shizuku-shared.jar" "$DEPS/libs/shizuku-provider.jar"

python3 "$APP/pack_apk.py" "$APP" "$BUILD"
"$BUILD_TOOLS/zipalign" -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"
KS_PASS=$KS_PASS KEY_PASS=$KEY_PASS \
"$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-key-alias "$KS_ALIAS" \
    --ks-pass env:KS_PASS --key-pass env:KEY_PASS \
    --out "$OUT" "$BUILD/aligned.apk"
echo "APK: $OUT"
