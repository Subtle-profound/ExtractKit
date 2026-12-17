#!/system/bin/sh
# ExtractKit native launcher: two-stage 6.1 loader, then root staging.
# Guard: a live kernelsu module exits before touching the heap again.
if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
  echo "[ksu] module already live"
  exit 0
fi
R=/data/local/tmp
if [ ! -x "$R/ek99491_stage1" ] || [ ! -x "$R/ek99491_stage2" ]; then
  echo "[ksu] native stage missing"
  exit 1
fi
"$R/ek99491_stage1" --stage pwn --no-avc >/dev/null 2>&1
sleep 1
exec "$R/ek99491_stage2" --stage pwn --no-avc
