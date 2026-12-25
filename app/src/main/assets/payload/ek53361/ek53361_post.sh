#!/system/bin/sh
# 53361 薄 post：引擎在 credchild 自证 uid=0 后以 uid0 执行本脚本；SELinux 状态仅诊断。
# 这里只做入口自检与移交；装载、注册、强证据校验、enforce 恢复全部由统一 finalizer 完成。
# 入参字面量由 Ek53361.renderPost 按本轮资产渲染：__MGR__ / __LOADER_MODE__。
D=${EK53361_DIR:-/data/local/tmp/ek53361}
MGR=__MGR__
LOADER='__LOADER_MODE__'
FINAL=/data/local/tmp/extract-kit/ek_finalize.sh
STAGE=/data/local/tmp/extract-kit/ksu_stage.sh
umask 022
: > "$D/post.log" 2>/dev/null
exec >> "$D/post.log" 2>&1
chmod 0644 "$D/post.log" 2>/dev/null
rm -f "$D/ksu.done" 2>/dev/null
echo "EK53361_POST_START ts=$(date +%s 2>/dev/null)"
case "$LOADER" in kopatch|lateload) ;; *) echo "EK53361_HANDOFF=FAIL why=bad_loader loader=$LOADER"; exit 1 ;; esac
_u=$(id -u 2>/dev/null)
_e=$(cat /sys/fs/selinux/enforce 2>/dev/null | tr -d ' \r\n')
case "$_e" in 0|1) ;; *) _e=unknown ;; esac
if [ "$_u" != "0" ] || [ "$_e" = "unknown" ]; then
  echo "EK53361_HANDOFF=FAIL why=entry_gate uid=${_u:-unknown} enforce=${_e:-unknown}"
  exit 1
fi
echo "EK53361_ROOT_VERIFY uid=0 euid=0 enforce=$_e"
# This engine cleared SELinux; module.sig_enforce is cleared here in the same
# uid=0 window by its own decrement primitive.  Address lookup is ONLY the
# full symbol table (or /proc/kallsyms); no chain profile is consulted.
SYMS=${EXTRACTKIT_SYMS:-}
if [ -z "$SYMS" ]; then
  for _f in "$D"/ksyms/*.ksyms; do [ -s "$_f" ] && SYMS="$_f" && break; done
fi
SIGPARAM=/sys/module/module/parameters/sig_enforce
if [ -z "$SYMS" ] || [ ! -r "$SYMS" ]; then
  echo "EK53361_SIGCLEAR=skipped_no_syms"
elif ! grep -qE '^(sig_enforce|0x[0-9a-fA-F]+ [A-Za-z] sig_enforce)[[:space:]]' "$SYMS"; then
  echo "EK53361_SIGCLEAR=skipped_no_symbol"
elif [ ! -e "$SIGPARAM" ]; then
  echo "EK53361_SIGCLEAR=skipped_absent"
else
  _sv=$(tr -d ' \r\n' < "$SIGPARAM" 2>/dev/null)
  case "$_sv" in 0|N|n) _sv=0 ;; esac
  if [ "$_sv" = 0 ]; then
    echo "EK53361_SIGCLEAR=already_zero"
  else
    echo "EK53361_SIGCLEAR=primitive state=${_sv:-unknown} syms=$SYMS"
    "$D/EK-53361" sigclear --syms "$SYMS"
    _sv=$(tr -d ' \r\n' < "$SIGPARAM" 2>/dev/null)
    case "$_sv" in 0|N|n) _sv=0 ;; esac
    if [ "$_sv" != 0 ]; then
      echo "EK53361_HANDOFF=FAIL why=sigclear_failed state=${_sv:-unknown}"
      exit 11
    fi
    echo "EK53361_SIGCLEAR=off_primitive readback=0"
  fi
fi
if [ ! -f "$FINAL" ] || [ ! -f "$STAGE" ]; then
  echo "EK53361_HANDOFF=FAIL why=finalizer_missing final=$FINAL stage=$STAGE"
  exit 1
fi
KON=$(sed -n 's/^ksu_module_name=//p' "$D/EK-53361.profile" 2>/dev/null | head -n 1)
KON=${KON%.ko}
case "$KON" in ''|*[!A-Za-z0-9_]*) KON=kernelsu ;; esac
KSUD="$D/ksud"; [ -f "$KSUD" ] || KSUD=''
SLIDE=''
if [ "$LOADER" = kopatch ]; then
  SLIDE=$(cat "$D/slide" 2>/dev/null | tr -d ' \r\n')
  case "$SLIDE" in 0x[0-9a-fA-F]*) ;; *) SLIDE=$(grep -h -o 'EK53361_SLIDE=0x[0-9a-fA-F]*' "$D/safegate.log" "$D/capwrite.log" 2>/dev/null | tail -n 1 | sed 's/.*=//') ;; esac
fi
unset EXTRACTKIT_REGISTER_ONLY EXTRACTKIT_ENFORCE_PATH EXTRACTKIT_PROBE_ONLY EXTRACTKIT_DRYRUN REGISTER_ONLY ENFORCE_PATH PROBE_ONLY DRYRUN
export EXTRACTKIT_LOADER="$LOADER" EXTRACTKIT_FIN_DIR="$D" EXTRACTKIT_STAGE="$STAGE" EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_KSUD_PATH="$KSUD" EXTRACTKIT_SLIDE="$SLIDE" EXTRACTKIT_SLIDE_LOG="$D/post.log"
echo "EK53361_HANDOFF=finalizer mode=$LOADER mgr=$MGR"
sh "$FINAL"
rc=$?
echo "EK53361_FINALIZE_RC=$rc"
if [ "$rc" = 0 ]; then echo 'EK53361_KSU_RESULT=OK finalizer_rc=0'; else echo "EK53361_KSU_RESULT=FAIL finalizer_rc=$rc"; fi
echo "done rc=$rc" > "$D/ksu.done" 2>/dev/null; chmod 0644 "$D/ksu.done" 2>/dev/null
exit "$rc"
