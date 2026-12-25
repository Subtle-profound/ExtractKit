#!/usr/bin/env bash
# 重建 Honor PTP-AN10 / 6.6.139 g160 的专用静态引擎。
# 源码来自 zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged（GPL-2.0-only，
# commit be6cbd9fc045bba0eb0d92e394dc38d92b7239ca），边界改造见 docs/CHAIN-AUDIT.md。
# 用法：NDK=<含 android-ndk-r27b 的目录> bash tools/rebuild-143204-honor.sh [输出路径]
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NDK=${NDK:-/d/deepseek work/toolchain/ndk/android-ndk-r27b}
CC=${CC:-"$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android35-clang.cmd"}
OUT=${1:-"$ROOT/app/src/main/assets/payload/ek143204/uar-honor"}
SRC="$ROOT/payload/src/ek143204-honor"
# NDK r27b 的 Android 目标生成 static PIE（ET_DYN）；无 PT_INTERP、无 NEEDED。
"$CC" -O2 -std=gnu11 -static -s -ffunction-sections -fdata-sections \
  -Wl,--gc-sections -I "$SRC" -pthread \
  "$SRC/uar_61821.c" "$SRC/hybrid_143466.c" "$SRC/profile.c" -ldl -o "$OUT"
sha256sum "$OUT"
