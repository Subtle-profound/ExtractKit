#!/bin/sh
# Rebuild EK-97935 (AwesomeHyper/CVE-2026-97935, GPL-2.0-only, commit f648b144aeff2c335e3cbf90e075899f5bb90fad).
# Source: payload/src/ek97935/cve97935.c + profile.c/profile.h; addresses and layouts come from the profile.
# ExtractKit boundary: uid=0 (SELinux state optional) -> EXTRACTKIT_FINALIZE_SH only.
# The parent parks to keep the reclaimed objects alive, so do not run the output on a host.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/payload/src/ek97935"
OUT="$ROOT/app/src/main/assets/payload/ek97935/bin"
NDK="${ANDROID_NDK_HOME:-/d/deepseek work/toolchain/ndk/android-ndk-r27b}"
CC="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe"
mkdir -p "$OUT"
"$CC" --target=aarch64-linux-android35 --sysroot="$NDK/toolchains/llvm/prebuilt/windows-x86_64/sysroot" \
  -O2 -std=gnu11 -static -fno-pic -Wall -Wextra -I"$SRC" \
  -ffunction-sections -fdata-sections "$SRC/cve97935.c" "$SRC/profile.c" \
  -o "$OUT/ek97935" -Wl,--gc-sections -Wl,--build-id=none -Wl,-z,norelro -pthread
chmod 755 "$OUT/ek97935" 2>/dev/null || true
echo "rebuilt: $OUT/ek97935"
