#!/system/bin/sh
# 99235：载荷只提权到 uid 0 + permissive；装载器与注册、enforce 恢复交给 ek_finalize.sh。
D=/data/local/tmp/ek99235
H=$D/ek99235
PROF=$D/ek99235.profile
STAGE=/data/local/tmp/extract-kit/ek_finalize.sh
KSTAGE=/data/local/tmp/extract-kit/ksu_stage.sh
echo "EK99235_STAGE=start"
module_live() { grep -Eq '^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) ' /proc/modules 2>/dev/null; }
if module_live; then
  echo "EK99235_RESULT=OK module_live=1 via=proc_modules already_live=1"
  echo "[+] ksu ready"
  echo "<<ek99235-eof>>"
  exit 0
fi

[ -x "$H" ] || { echo "EK99235_RESULT=FAIL why=no_harness"; exit 1; }
[ -s "$PROF" ] || { echo "EK99235_RESULT=FAIL why=no_profile"; exit 1; }
[ -f "$STAGE" ] || { echo "EK99235_RESULT=FAIL why=no_finalize"; exit 1; }
[ -f "$KSTAGE" ] || { echo "EK99235_RESULT=FAIL why=no_stage"; exit 1; }
mkdir -p "$D/ksyms" 2>/dev/null
if [ -z "${CVE99235_RELEASE:-}" ]; then
  KREL=$(uname -r 2>/dev/null)
  if [ -z "$KREL" ]; then
    echo "EK99235_RESULT=FAIL why=no_kernel_release"
    echo "<<ek99235-eof>>"
    exit 78
  fi
  export CVE99235_RELEASE="$KREL"
fi
export CVE99235_PROFILE="$PROF"
export CVE99235_MODE=cmd
export CVE99235_CMD="sh $STAGE"
export EXTRACTKIT_MGR="${EK99235_MGR:-com.sukisu.ultra}"
export EXTRACTKIT_DRYRUN=0
export EXTRACTKIT_REGISTER_ONLY=0
export EXTRACTKIT_KO_NAME="${EK99235_KO_NAME:-kernelsu}"
export EXTRACTKIT_STAGE="$KSTAGE"
export EXTRACTKIT_FIN_DIR="$D"
export EXTRACTKIT_LOADER="${EK99235_LOADER:-lateload}"
export EXTRACTKIT_KSUD_PATH="${EK99235_KSUD_PATH:-}"
export EXTRACTKIT_MGR_UID="${EK99235_MGR_UID:-}"
export EXTRACTKIT_APP_ROOT="${EK99235_APP_ROOT:-/data/app}"
export CVE99235_SLIDE_FILE="$D/slide"
rm -f "$D/slide" 2>/dev/null
EK=$D/EK-53361
EPROF=$D/kaslrleak.profile
SLIDE="$EK99235_SLIDE"
if [ -z "$SLIDE" ] && [ -x "$EK" ] && [ -s "$EPROF" ]; then
  i=0
  while [ "$i" -lt 3 ]; do
    i=$((i + 1))
    KOUT=$("$EK" --profile "$EPROF" kaslrleak 2>&1)
    SLIDE=$(echo "$KOUT" | grep -o "slide=0x[0-9a-f]*" | head -n 1 | cut -d= -f2)
    [ -n "$SLIDE" ] && break
    sleep 1
  done
  echo "EK99235_KASLRLEAK_TRIES=$i slide=${SLIDE:-absent}"
  [ -n "$SLIDE" ] || echo "$KOUT" | tail -n 5
fi
if [ -z "$SLIDE" ]; then
  echo "EK99235_RESULT=FAIL why=no_kaslr"
  echo "<<ek99235-eof>>"
  exit 1
fi
echo "EK99235_STAGE=five_writes slide=$SLIDE"
# ek_finalize.sh 的 kopatch 需要同一份 slide 做 ko 重定位；EXTRACTKIT_SYMS 由 App 随命令带入。
export EXTRACTKIT_SLIDE="$SLIDE"
"$H" "$SLIDE" 400 > "$D/harness.log" 2>&1
HRC=$?
tail -n 80 "$D/harness.log" 2>/dev/null
if grep -q "^EK_FINALIZE=OK" "$D/harness.log" 2>/dev/null && module_live; then
  echo "EK99235_RESULT=OK module_live=1 via=proc_modules"
  echo "[+] ksu ready"
else
  MISS=$(grep -m1 -E "^EK_FINALIZE=FAIL|^KSU_MISSING" "$D/harness.log" 2>/dev/null)
  echo "EK99235_RESULT=FAIL module_live=0 harness_rc=$HRC ${MISS:+why=$MISS}"
fi
echo "<<ek99235-eof>>"
