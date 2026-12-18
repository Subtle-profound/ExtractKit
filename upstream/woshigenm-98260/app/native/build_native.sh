#!/bin/sh
# Build the app native library and its launcher.
#
#   ANDROID_NDK_HOME=/opt/android-ndk-r29 sh app/native/build_native.sh
#
# Outputs:
#   app/prebuilt/arm64/libmagicroot.so
#   app/prebuilt/arm64/magicroot        (also copied to app/assets/magicroot)
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
NDK=${ANDROID_NDK_HOME:-/opt/android-ndk-r29}
API=${API:-30}
HOST_TAG=${HOST_TAG:-linux-x86_64}
CC=$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang
OUT=$APP/prebuilt/arm64
OBJ=$OUT/obj

[ -x "$CC" ] || { echo "clang not found: $CC" >&2; exit 1; }
mkdir -p "$OBJ"

CFLAGS="-O2 -g0 -fPIC -pthread -Wall -Wextra -Wno-unused-parameter -I$ROOT/src"

echo "CC cve98260.c"
"$CC" $CFLAGS -c "$HERE/cve98260.c" -o "$OBJ/cve98260.o"
echo "CC ko_patch.c"
"$CC" $CFLAGS -Dmain=ko_patch_cli -c "$HERE/ko_patch.c" -o "$OBJ/ko_patch.o"

echo "LD libmagicroot.so"
"$CC" -shared -pthread -Wl,-soname,libmagicroot.so -Wl,-z,max-page-size=16384 \
    -o "$OUT/libmagicroot.so" "$OBJ/cve98260.o" "$OBJ/ko_patch.o"

echo "CC magicroot"
"$CC" -O2 -g0 -fPIE -pie -pthread -Wall -Wextra \
    -Wl,-z,max-page-size=16384 \
    -o "$OUT/magicroot" "$HERE/launcher.c" -ldl

cp "$OUT/magicroot" "$APP/assets/magicroot"
chmod 755 "$OUT/magicroot" "$APP/assets/magicroot"
echo "built $OUT/libmagicroot.so and $OUT/magicroot"
