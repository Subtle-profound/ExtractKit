#!/bin/sh
# Rebuild CVE-2026-98260 exploit with runtime CVE98260_PROFILE JSON support.
# Usage: sh tools/rebuild-98260.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/tools/upstream-98260"
OUT="$ROOT/app/src/main/assets/payload/m6/bin"
CC="D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe"
SYSROOT="D:/dsh tool/android-ndk-r30/toolchains/llvm/prebuilt/windows-x86_64/sysroot"
TARGET="--target=aarch64-linux-android30"
mkdir -p "$OUT"
"$CC" "$TARGET" --sysroot="$SYSROOT" -O2 -g0 -fPIC -pthread -I"$SRC" -c "$SRC/cve98260.c" -o "$SRC/cve98260.o"
"$CC" "$TARGET" --sysroot="$SYSROOT" -O2 -g0 -fPIC -pthread -Wall -Wextra -Wno-unused-parameter -I"$SRC" -c "$SRC/ko_patch.c" -o "$SRC/ko_patch.o" -Dmain=ko_patch_cli
"$CC" "$TARGET" --sysroot="$SYSROOT" -fuse-ld=lld -shared -pthread -Wl,-soname,libmagicroot.so -Wl,-z,max-page-size=16384 "$SRC/cve98260.o" "$SRC/ko_patch.o" -o "$OUT/libmagicroot.so"
"$CC" "$TARGET" --sysroot="$SYSROOT" -O2 -g0 -fPIE -pie -pthread -Wl,-z,max-page-size=16384 -ldl "$SRC/launcher.c" -o "$OUT/exploit-98260-dyn"
echo "rebuilt: $OUT/libmagicroot.so $OUT/exploit-98260-dyn"
