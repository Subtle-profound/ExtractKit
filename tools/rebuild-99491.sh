#!/usr/bin/env bash
# Rebuild the restored upstream Aoki-Shinshi CVE-2026-99491 tracefs engine
# for ExtractKit.  Link the upstream three-object layout: exp.o, ko_patch.o,
# ksu_boot.o.  No local cred/caps writer or carrier is linked.
#
# Usage: NDK=/path/to/android-ndk-r29 sh tools/rebuild-99491.sh [output]
# The script builds twice and refuses to install unless the stripped ELFs are byte-identical.
# NDK r29 (clang 21) and the API24 wrapper are significant; r27b/static output is different.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/payload/src/ek99491"
OUT="${1:-$ROOT/app/src/main/assets/payload/ek99491tracefs/ek99491tracefs-6.6}"
NDK="${NDK:-${ANDROID_NDK_HOME:-}}"

if [[ -z "$NDK" || ! -d "$NDK" ]]; then
  echo "error: set NDK to an extracted Android NDK r29" >&2
  exit 1
fi
CC=""; STRIP=""
for host in windows-x86_64 linux-x86_64 darwin-x86_64; do
  BIN="$NDK/toolchains/llvm/prebuilt/$host/bin"
  for cand in "$BIN/aarch64-linux-android24-clang.cmd" "$BIN/aarch64-linux-android24-clang" "$BIN/aarch64-linux-android24-clang.exe"; do
    if [[ -f "$cand" ]]; then CC="$cand"; break; fi
  done
  for cand in "$BIN/llvm-strip.exe" "$BIN/llvm-strip"; do
    if [[ -f "$cand" ]]; then STRIP="$cand"; break; fi
  done
  if [[ -n "$CC" && -n "$STRIP" ]]; then break; fi
done
if [[ -z "$CC" || -z "$STRIP" ]]; then
  echo "error: missing API24 clang or llvm-strip in NDK $NDK" >&2
  exit 1
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# API24 delegate selects the matching android24 sysroot; do not add --target or static flags.
CFLAGS='-O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong'
for pass in a b; do
  D="$WORK/$pass"; mkdir -p "$D"
  echo "[build] pass $pass: exp.c + ko_patch.c + ksu_boot.c (NDK r29, API24, dynamic PIE)"
  for unit in exp ko_patch ksu_boot; do
    "$CC" $CFLAGS -c "$SRC/$unit.c" -o "$D/$unit.o"
  done
  "$CC" -pie -o "$D/eksu" "$D/exp.o" "$D/ko_patch.o" "$D/ksu_boot.o"
  "$STRIP" -s -o "$D/eksu.strip" "$D/eksu"
  (cd "$D" && sha256sum eksu.strip 2>/dev/null | cut -d' ' -f1 > sum || shasum -a 256 eksu.strip | cut -d' ' -f1 > sum)
done
if ! cmp -s "$WORK/a/eksu.strip" "$WORK/b/eksu.strip"; then
  echo "error: rebuilt ELFs differ between passes" >&2; exit 1
fi
mkdir -p "$(dirname "$OUT")"
cp "$WORK/a/eksu.strip" "$OUT"
echo "[build] size=$(wc -c < "$OUT" | tr -d ' ') sha256=$(cat "$WORK/a/sum")"
echo "[build] expected size/hash are pinned by check-artifacts.py and the payload catalog"
echo "[build] then update PayloadCatalog/ExtractEngine, payload/artifacts/fingerprint.json, check-artifacts.py --write, gen-sums.py --write, and tests"
