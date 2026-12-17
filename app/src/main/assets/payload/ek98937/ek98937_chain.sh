#!/system/bin/sh
# ExtractKit ek98937 integration entry. Runs only the bundled native payload;
# kernel base and structure layout are supplied by calibration, never a g-token table.
set -u
D="${EK98937_HOME:-/data/local/tmp/ek98937}"
RD="$D/relay"
EK98937_HOME="$D"; export EK98937_HOME
L() { echo "[ek98937] $*"; }
REL=$(uname -r)
# KMI is diagnostic only. The APK already selected and adapted the bundled module for this
# release (including the android13/android14 5.15 variants), so this script has no version gate.
KO="$D/lkm/ek98937_lkm_runtime.ko"
[ -s "$KO" ] || { L "missing runtime LKM: $KO"; exit 21; }
BASE="${EK98937_BASE:-}"
if [ -z "$BASE" ]; then BASE=$(awk '$3=="_stext"{print $1; exit}' /proc/kallsyms 2>/dev/null); fi
case "$BASE" in
  0x*|0X*) ;;
  *)
    # Fallback: 98937 own tracefs/k_itimer calibration. Only an aligned slide is accepted.
    L "kallsyms base unavailable; trying bundled 98937 tracefs calibration"
    CAL="$RD/calib"; mkdir -p "$CAL"; rm -f "$CAL/slide.txt" "$RD/calib.log"
    /system/bin/env -i PATH=/system/bin:/vendor/bin HOME="$CAL" TMPDIR="$CAL" CVE98937_HOME="$CAL" ANDROID_ROOT=/system ANDROID_DATA=/data /system/bin/timeout 12 "$D/ek98937_calib_exec" "$D/ek98937_tracefs_core" calibrate-a --slide < /dev/null > "$RD/calib.log" 2>&1
    CRC=$?; L "tracefs calibrator rc=$CRC bytes=$(wc -c < "$RD/calib.log" 2>/dev/null)"
    # 9.7xx: 只转发结论行（原来是 calibrate-a 的每一行进日志，几十行纯噪声）；
    # Kotlin 侧只认 EK98937_RESULT=OK，这里逐行转发没有任何消费者。
    grep -E "C98937_(STATUS|SLIDE)" "$RD/calib.log" 2>/dev/null | tail -n 2 | while IFS= read -r ln; do L "$ln"; done
    SL=""; [ -f "$CAL/slide.txt" ] && SL=$(tr -d " \r\n" < "$CAL/slide.txt" 2>/dev/null)
    case "$SL" in 0x*|0X*) ;; *) L "tracefs calibration produced no slide"; exit 22;; esac
    SL=$(printf "%s" "$SL" | tr "A-F" "a-f")
    printf "%s" "$SL" | grep -Eq "^0x[0-9a-f]{1,16}$" || { L "tracefs calibration returned invalid slide=$SL"; exit 22; }
    LOW=$(printf "%s" "$SL" | sed "s/^0x//"); while [ "${#LOW}" -lt 6 ]; do LOW="0$LOW"; done; LOW=$(printf "%s" "$LOW" | sed "s/.*\(......\)$/\1/")
    case "$LOW" in 000000|200000|400000|600000|800000|a00000|c00000|e00000) ;; *) L "tracefs calibration rejected unaligned weak slide=$SL"; exit 22;; esac
    BASE=$(awk -v a="ffffffc008000000" -v b="$SL" 'function h(c){return index("0123456789abcdef",c)-1} function p(h,i){h=tolower(h);sub(/^0x/,"",h);while(length(h)<16)h="0"h;return h} BEGIN{a=p(a);b=p(b);c=0;r="";for(i=16;i>=1;i--){s=h(substr(a,i,1))+h(substr(b,i,1))+c;c=int(s/16);r=substr("0123456789abcdef",(s%16)+1,1)r} print "0x" r}')
    L "tracefs calibration slide=$SL base=$BASE"
    ;;
esac
L "kernel=$REL base=$BASE"
mkdir -p "$RD" && : > "$RD/cmd" && : > "$RD/out" && chmod 666 "$RD/cmd" "$RD/out" || { L "cannot prepare relay dir $RD"; exit 19; }
# GL3_MODE=ksu(15) needs a live name→address table for root.ko relocation.
# The bundled list is names only; addresses must come from this boot.
SYMS="$RD/gl3_syms.runtime"
: > "$SYMS"
if [ -r /proc/kallsyms ]; then
  awk 'NR==FNR {want[$1]=1; next} ($3 in want) && length($1)==16 && $1 !~ /^0+$/ {print $3, "0x" $1}' "$D/ek98937_symnames.txt" /proc/kallsyms > "$SYMS"
fi
# An empty table is not fatal: the engine falls back to its compiled-in symbol table.
if ! grep -q " 0x" "$SYMS" 2>/dev/null; then L "runtime kallsyms unavailable; using compiled-in symbol table"; fi
# 9.7xx: 原来的 syms 计数只是日志，却每次多 fork 一个 grep -c；空表的告警上一行已经给了。
SEQF="$RD/seq"; echo 0 > "$SEQF"
MARK=/data/local/tmp/rooted; rm -f "$MARK"
# Write plan. No manual calibration: the four GhostLock locks, ext4_fs_type and
# init_task come from this boot's kallsyms. Addresses exceed mksh's 32-bit
# arithmetic, so the 64-bit math below is done per hex digit in awk.
OPS="${EK98937_OPS:-}"; TASK="${EK98937_INIT_TASK_OFF:-}"; ENGINE="$D/ek98937_engine"
if [ -z "$OPS" ] && [ -r /proc/kallsyms ]; then
  PF="$RD/plan.env"
  awk '
    function h2d(c) { return index("0123456789abcdef", c) - 1 }
    function pad(h,  i) { h = tolower(h); sub(/^0x/, "", h); while (length(h) < 16) h = "0" h; return h }
    function goodaddr(a) { return length(a) == 16 && a ~ /^[0-9a-f]+$/ && a !~ /^0+$/ }
    function sub64(a, b,  i, s, br, r) {
      a = pad(a); b = pad(b); br = 0; r = ""
      for (i = 16; i >= 1; i--) {
        s = h2d(substr(a, i, 1)) - h2d(substr(b, i, 1)) - br
        if (s < 0) { s += 16; br = 1 } else br = 0
        r = substr("0123456789abcdef", s + 1, 1) r
      }
      return r
    }
    function add64(a, n,  i, s, c, r) {
      a = pad(a); c = n; r = ""
      for (i = 16; i >= 1; i--) {
        s = h2d(substr(a, i, 1)) + c; c = int(s / 16)
        r = substr("0123456789abcdef", (s % 16) + 1, 1) r
      }
      return r
    }
    function neg64(a,  i, s, c, r) {
      a = pad(a); c = 1; r = ""
      for (i = 16; i >= 1; i--) {
        s = 15 - h2d(substr(a, i, 1)) + c; c = int(s / 16)
        r = substr("0123456789abcdef", (s % 16) + 1, 1) r
      }
      return r
    }
    { if ($3 == "_stext" && !st) st = $1
      if ($3 == "init_task" && !it) it = $1
      if ($3 == "ext4_fs_type" && !ex) ex = $1
      if ($3 == "init_uts_ns" && !un) un = $1 }
    END {
      st = pad(st); it = pad(it); ex = pad(ex); un = pad(un)
      # A restricted kallsyms can expose the names with zero or truncated addresses.
      if (!goodaddr(st) || !goodaddr(it) || !goodaddr(ex) || !goodaddr(un)) exit 3
      # Fixed-width hex compares like unsigned values. Reject reversed symbols before subtracting.
      if (it <= st || ex <= st || un <= st) exit 3
      print "TASK=" sub64(it, st)
      print "EXT4=" sub64(ex, st)
      print "NEG=" neg64(st)
      print "L0=" add64(un, 8)
      print "L1=" add64(un, 80)
      print "L2=" add64(un, 96)
      print "L3=" add64(un, 272)
    }' /proc/kallsyms > "$PF" 2>/dev/null
  if [ -s "$PF" ]; then
    T=$(sed -n 's/^TASK=//p' "$PF"); E=$(sed -n 's/^EXT4=//p' "$PF"); N=$(sed -n 's/^NEG=//p' "$PF")
    L0=$(sed -n 's/^L0=//p' "$PF"); L1=$(sed -n 's/^L1=//p' "$PF")
    L2=$(sed -n 's/^L2=//p' "$PF"); L3=$(sed -n 's/^L3=//p' "$PF")
    if [ -n "$T" ] && [ -n "$E" ] && [ -n "$N" ] && [ -n "$L0" ] && [ -n "$L1" ] && [ -n "$L2" ] && [ -n "$L3" ]; then
      OPS="0x$L0:0x$E:@0x$T,0x$L1:0x$N,0x$L2:0x$N,0x$L3:0x$N"
      TASK="0x$T"
      L "runtime plan init_task=$TASK ext4_rel=0x$E neg=$N"
    fi
  fi
fi
if [ -n "$OPS" ]; then
  case "$OPS" in *[!0-9a-fA-FxX:@,]*) L "invalid EK98937_OPS"; exit 29;; esac
  [ "${#OPS}" -le 511 ] || { L "EK98937_OPS exceeds 511 bytes"; exit 29; }
  # The ops candidate takes init_task from GL3_TARGET_OFF; it has no legacy fallback.
  case "$TASK" in 0[xX]*) ;; *) L "EK98937_INIT_TASK_OFF required for ops candidate"; exit 29;; esac
  case "${TASK#??}" in ""|*[!0-9a-fA-F]*) L "invalid EK98937_INIT_TASK_OFF"; exit 29;; esac
  [ "${#TASK}" -le 18 ] || { L "EK98937_INIT_TASK_OFF exceeds 64 bits"; exit 29; }
  case "${TASK#??}" in *[1-9a-fA-F]*) ;; *) L "EK98937_INIT_TASK_OFF must be nonzero"; exit 29;; esac
  [ -x "$D/ek98937_engine_ops" ] || { L "missing ek98937_engine_ops"; exit 29; }
  ENGINE="$D/ek98937_engine_ops"; L "ops-driven plan: ${#OPS} bytes, init_task=$TASK"
fi
if [ -z "$OPS" ]; then L "no runtime plan; using bundled legacy engine"; fi
if grep -q "^kernelsu " /proc/modules 2>/dev/null; then L "kernelsu already live; reuse"; L "EK98937_RESULT=OK"; exit 0; fi
if [ -n "$OPS" ]; then
  GL3_MODE=ksu GL3_OPS="$OPS" GL3_TARGET_OFF="$TASK" GL3_BASE="$BASE" GL3_SYMS="$SYMS" GL3_SYMS_OUT="$RD/gl3_syms.report" GL3_KO="$D/ek98937_root.ko" GL3_CMDF="$RD/cmd" GL3_OUTF="$RD/out" "$ENGINE" > "$RD/engine.log" 2>&1 &
else
  GL3_MODE=ksu GL3_BASE="$BASE" GL3_SYMS="$SYMS" GL3_SYMS_OUT="$RD/gl3_syms.report" GL3_KO="$D/ek98937_root.ko" GL3_CMDF="$RD/cmd" GL3_OUTF="$RD/out" "$ENGINE" > "$RD/engine.log" 2>&1 &
fi
EPID=$!; L "engine pid=$EPID"
i=0; while [ "$i" -lt 75 ]; do [ -s "$MARK" ] && break; kill -0 "$EPID" 2>/dev/null || break; sleep 1; i=$((i+1)); done
[ -s "$MARK" ] || { L "privilege stage did not finish (engine log: $RD/engine.log)"; kill "$EPID" 2>/dev/null; exit 23; }
L "privilege stage ready: $(head -1 "$MARK")"
as_root() {
  n=$(cat "$SEQF" 2>/dev/null); case "$n" in *[!0-9]*|"") n=0;; esac; n=$((n+1)); echo "$n" > "$SEQF"
  M="__ek${n}__"; : > "$RD/out"
  # Propagate the step exit status through the relay marker; a marker alone means the shell ran, not that the step succeeded.
  # Both $? and $__ek_rc must reach the engine literally: escape them so this shell expands neither.
  printf "sh %s > %s/step.log 2>&1; __ek_rc=\$?; echo %s=\$__ek_rc\n" "$1" "$D" "$M" > "$RD/cmd"
  j=0
  while [ "$j" -lt 90 ]; do
    if grep -q "^${M}=" "$RD/out" 2>/dev/null; then
      line=$(grep "^${M}=" "$RD/out" | head -1); rc=${line#*=}
      case "$rc" in *[!0-9]*|"") L "step $1 returned no status"; return 1;; esac
      [ "$rc" -eq 0 ] || { L "step $1 failed rc=$rc (see $D/step.log)"; return 1; }
      L "step $1 ok"; return 0
    fi
    sleep 1; j=$((j+1))
  done
  L "step $1 timeout"; return 1
}
as_root "$D/ek98937_policy.sh" || true
as_root "$D/ek98937_kptr.sh" || { L "kptr unlock failed"; exit 30; }
as_root "$D/ek98937_install_ksud.sh" || exit 24
W="$D/ek98937_kernelsu.ko"; cp "$KO" "$W" || exit 25
as_root "$D/ek98937_patch.sh" || exit 26
as_root "$D/ek98937_load.sh" || exit 27
i=0; while [ "$i" -lt 15 ]; do grep -q "^kernelsu " /proc/modules 2>/dev/null && break; sleep 1; i=$((i+1)); done
grep -q "^kernelsu " /proc/modules 2>/dev/null || { L "module absent: $D/step.log"; exit 28; }
L "EK98937_RESULT=OK"
exit 0
