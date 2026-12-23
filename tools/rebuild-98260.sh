#!/bin/sh
# Rebuild EK-98260 official timer (YuKongA/CVE-2026-98260, MIT).
# Source: payload/src/ek98260/timer.c + profile.h; runtime addresses come from the profile file.
# ExtractKit patch: uid=0 fake creds -> SELinux permissive -> ek_finalize.sh only.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/payload/src/ek98260"
OUT="$ROOT/app/src/main/assets/payload/ek98260/bin"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then ANDROID_NDK_HOME="/d/deepseek work/toolchain/ndk/android-ndk-r27b"; fi
NDK="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/windows-x86_64"
mkdir -p "$OUT"
"$NDK/bin/clang.exe" --target=aarch64-linux-android35 --sysroot="$NDK/sysroot" \
  -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I"$SRC" \
  -ffunction-sections -fdata-sections "$SRC/timer.c" -o "$OUT/ek98260" \
  -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro -pthread
chmod 755 "$OUT/ek98260" 2>/dev/null || true
echo "rebuilt: $OUT/ek98260"
