#!/usr/bin/env bash
# 用 Android NDK 重编 ek143204 链的 uar（静态 arm64），产物写回 assets。
#
#   NDK=/path/to/android-ndk ./tools/build-payload.sh [输出路径]
#
# 默认产物：app/src/main/assets/payload/ek143204/uar —— 350,104 B，
# sha256 b0b7d24fcd8422d1e72241e769f7d2e5f20746686181b6d0c6da6b17c23db300
# （2026-12-19 用 NDK r30 实测逐字节可复现）。
#
# 必须站在 payload/src/ek143204 里编：uar.c 在第 1512/1513 行 #include "stageb.inc"
# 与 "lateload.inc"，两个 .inc 不能改名、不能搬走。
#
# 9.688：这个脚本原本编的是 payload/src/ek-core-uid0.c（98260 链），随该链下架
# 改为 uar。改完记得同步三处哈希：PayloadCatalog / 两份 SHA256SUMS / fingerprint.json
# （顺序：tools/check-artifacts.py --write → tools/gen-sums.py --write → 单测）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$ROOT/payload/src/ek143204"
OUT="${1:-$ROOT/app/src/main/assets/payload/ek143204/uar}"
NDK="${NDK:-${ANDROID_NDK_HOME:-}}"

for f in uar.c profile.c stageb.inc lateload.inc; do
  if [[ ! -f "$SRC_DIR/$f" ]]; then
    echo "error: 找不到 $SRC_DIR/$f" >&2
    exit 1
  fi
done

if [[ -z "$NDK" || ! -d "$NDK" ]]; then
  echo "error: 需要 NDK。用法: NDK=/path/to/android-ndk $0 [输出路径]" >&2
  exit 1
fi

case "$(uname -s)" in
  Darwin) HOST=darwin-x86_64 ;;
  MINGW*|MSYS*|CYGWIN*) HOST=windows-x86_64 ;;
  *) HOST=linux-x86_64 ;;
esac

BIN="$NDK/toolchains/llvm/prebuilt/$HOST/bin"
# 优先用通用 clang + --target（实测能复现字节）；没有就退到带 target 的壳。
if [[ -x "$BIN/clang" || -x "$BIN/clang.exe" ]]; then
  CLANG="$BIN/clang"
  TARGET=(--target=aarch64-linux-android33)
elif [[ -x "$BIN/aarch64-linux-android33-clang" || -x "$BIN/aarch64-linux-android33-clang.cmd" ]]; then
  CLANG="$BIN/aarch64-linux-android33-clang"
  TARGET=()
else
  echo "error: 找不到 $BIN/clang 或 $BIN/aarch64-linux-android33-clang" >&2
  exit 1
fi

# payload/src/ksu_stage.h 是 assets/stage/ksu_stage.sh 的生成物（唯一源），漂移就先停。
PY_BIN=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import sys" >/dev/null 2>&1; then PY_BIN="$cand"; break; fi
done
if [ -n "$PY_BIN" ] && [[ -f "$ROOT/tools/gen-ksu-stage.py" ]]; then
  "$PY_BIN" "$ROOT/tools/gen-ksu-stage.py" --check || exit 1
else
  echo "[build] 跳过 gen-ksu-stage --check（本机没有 python）" >&2
fi

mkdir -p "$(dirname "$OUT")"

echo "[build] $SRC_DIR/uar.c + profile.c -> $OUT"
( cd "$SRC_DIR" && "$CLANG" "${TARGET[@]}" \
    -O2 -s -static \
    -Wall -Wextra -Wno-unused-parameter \
    -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -o "$OUT" uar.c profile.c )

SUM="$(sha256sum "$OUT" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$OUT" | cut -d' ' -f1)"
echo "[build] size=$(wc -c < "$OUT") sha256=$SUM"
echo "[build] 期望 350104 / b0b7d24fcd84…；不一致就别直接替换随包字节"
echo "[build] 替换后: python tools/check-artifacts.py --write && python tools/gen-sums.py --write && ./gradlew :app:testDebugUnitTest"
