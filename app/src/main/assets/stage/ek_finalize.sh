#!/system/bin/sh
# 统一收尾（所有链唯一收尾入口）：载荷只负责提权到 uid 0 + SELinux permissive；
# 装载器（kopatch / lateload）、管理器注册强证据校验、enforce 恢复与复验都在这里。
# env: EXTRACTKIT_LOADER=kopatch|lateload  EXTRACTKIT_FIN_DIR  EXTRACTKIT_STAGE  EXTRACTKIT_KSUD_PATH  EXTRACTKIT_MGR_UID
#      EXTRACTKIT_SYMS=<共用 ksyms 文件>  EXTRACTKIT_SLIDE=0x<slide>
#      EXTRACTKIT_SLIDE_LOG=<载荷 stdout 日志>（kopatch 缺省时从日志抓 slide；兼容 uar.log）
#      EXTRACTKIT_ENFORCE_PATH 仅离线测试注入；真机缺省 /sys/fs/selinux/enforce
# 输出协议：所有日志行以 [EK-FINAL] 开头；stdout 最后一行、且唯一以 EK_FINALIZE= 开头的行是结构化结果：
#   OK  : EK_FINALIZE=OK mode=<kopatch|lateload> mgr=<MGR> enforce=1 registered=verified
#   FAIL: EK_FINALIZE=FAIL mode=<m> why=<reason> enforce=<0|1|unknown>
# 本脚本不 fork 自身；由已提权到 uid=0 的子进程直接 `sh ek_finalize.sh` 调用。
D=${EXTRACTKIT_FIN_DIR:-/data/local/tmp/ekfin}
STAGE=${EXTRACTKIT_STAGE:-/data/local/tmp/extract-kit/ksu_stage.sh}
MGR=${EXTRACTKIT_MGR:-com.sukisu.ultra}
KON=${EXTRACTKIT_KO_NAME:-kernelsu}; KON=${KON%.ko}
[ -n "$KON" ] || KON=kernelsu
MODE=${EXTRACTKIT_LOADER:-lateload}
case "$MODE" in kopatch|lateload) ;; *) MODE=lateload ;; esac
ENF=${EXTRACTKIT_ENFORCE_PATH:-/sys/fs/selinux/enforce}
RESTORE_NEEDED=0
ENF_NOW=unknown

say() { echo "[EK-FINAL] $*"; }
read_enforce() { cat "$ENF" 2>/dev/null | tr -d ' \r\n'; }

# 只有前置校验（uid==0 且 enforce==0）通过之后才允许恢复 enforce；前置失败绝不写任何状态。
restore_enforce() {
  _e=$(read_enforce)
  if [ "$_e" != 1 ]; then
    echo 1 > "$ENF" 2>/dev/null
    _e=$(read_enforce)
  fi
  ENF_NOW=${_e:-unknown}
  [ "$_e" = 1 ]
}

# 唯一的失败出口：确保只输出一行 EK_FINALIZE=FAIL，且是最后一行。
finish_fail() {
  if [ "$RESTORE_NEEDED" = 1 ]; then
    RESTORE_NEEDED=0
    if restore_enforce; then
      say "enforce restored -> 1 after failure why=$1"
    else
      say "enforce restore FAILED after failure why=$1 readback=$ENF_NOW"
    fi
  fi
  _e=$(read_enforce)
  [ -n "$_e" ] || _e=unknown
  say "result=FAIL mode=$MODE why=$1 rc=${2:-1} enforce=$_e"
  echo "EK_FINALIZE=FAIL mode=$MODE why=$1 enforce=$_e"
  exit "${2:-1}"
}
fail() { finish_fail "$1" "${2:-1}"; }

# ================= 前置硬闸：先实测，再做任何装载/注册 ===================
# 这两个检查之后才会读 ksud、写文件、调 extractko / ek-loader / ksu_stage.sh。
say "precheck mode=$MODE mgr=$MGR"
_uid=$(id -u 2>/dev/null)
[ "$_uid" = 0 ] || fail not_root 3
_e=$(read_enforce)
[ "$_e" = 0 ] || fail not_permissive 11
RESTORE_NEEDED=1
say "precheck ok uid=0 enforce=0"

[ -f "$STAGE" ] || fail stage_missing 2

# ================= ksud / uid 发现（只读） ===================
BEST=${EXTRACTKIT_KSUD_PATH:-}
MUID=${EXTRACTKIT_MGR_UID:-}
if [ -z "$BEST" ] || [ ! -f "$BEST" ]; then
  BEST=
  LIBD=$(dirname "$(pm path "$MGR" 2>/dev/null | head -n 1 | sed "s/^package://")")/lib/arm64
  BS=0
  if [ -d "$LIBD" ]; then
    for f in "$LIBD"/*.so; do
      [ -f "$f" ] || continue
      [ "$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d " \n")" = 7f454c46 ] || continue
      s=0
      grep -qa "kernelsu\.ko" "$f" 2>/dev/null && s=$((s + 6))
      grep -qa "late-load" "$f" 2>/dev/null && s=$((s + 5))
      case "${f##*/}" in *ksud*) s=$((s + 4)) ;; *kernelsu*) s=$((s + 3)) ;; *ksu*) s=$((s + 1)) ;; esac
      if [ "$s" -gt "$BS" ]; then BS=$s; BEST=$f; fi
    done
  fi
  [ "$BS" -ge 8 ] || BEST=
fi
[ -n "$MUID" ] || MUID=$(dumpsys package "$MGR" 2>/dev/null | sed -n "s/.*userId=\([0-9][0-9]*\).*/\1/p" | head -n 1)
say "mode=$MODE mgr=$MGR ksud=${BEST:-none} uid=${MUID:-?} enforce=$(read_enforce)"

# ================= 按模式装载 ===================
if [ "$MODE" = "kopatch" ]; then
  ENGINE=$D/EK-53361
  ELOAD=$D/ek-loader
  [ -x "$ENGINE" ] || fail no_engine 4
  [ -x "$ELOAD" ] || fail no_loader 5
  [ -n "$BEST" ] || fail no_ksud 6
  REL=$(uname -r 2>/dev/null)
  [ -n "$REL" ] || fail no_release 7
  rm -f "$D/mgr.ko" "$D/mgr.patched.ko"
  "$ENGINE" extractko "$BEST" "$D" "$REL" > "$D/extractko.log" 2>&1 &
  EPID=$!
  n=0
  while [ "$n" -lt 120 ]; do
    [ -s "$D/mgr.ko" ] && break
    kill -0 "$EPID" 2>/dev/null || break
    sleep 1; n=$((n + 1))
  done
  wait "$EPID"; EXRC=$?
  if [ ! -s "$D/mgr.ko" ]; then
    tail -n 10 "$D/extractko.log" 2>/dev/null | sed "s/^/[EK-FINAL] extractko| /"
    fail "extractko_failed_rc_$EXRC" 8
  fi
  say "extractko ok rc=$EXRC ko=$(wc -c < "$D/mgr.ko") bytes"
  SYMS=${EXTRACTKIT_SYMS:-}
  if [ -z "$SYMS" ] || [ ! -s "$SYMS" ]; then
    SYMS=
    for f in "$D"/ksyms/*.ksyms; do
      [ -s "$f" ] && { SYMS=$f; break; }
    done
  fi
  [ -n "$SYMS" ] || fail no_syms 12
  SLIDE=${EXTRACTKIT_SLIDE:-}
  for lg in "${EXTRACTKIT_SLIDE_LOG:-}" "$D/uar.log"; do
    [ -n "$SLIDE" ] && break
    [ -n "$lg" ] && [ -f "$lg" ] || continue
    SLIDE=$(grep -o "slide *= *0x[0-9a-f]*" "$lg" 2>/dev/null | tail -n 1 | tr -d " " | cut -d= -f2)
  done
  [ -n "$SLIDE" ] || fail no_slide 13
  say "syms=$SYMS slide=$SLIDE"
  POUT=$("$ELOAD" patch "$D/mgr.ko" "$D/mgr.patched.ko" --syms "$SYMS" --slide "$SLIDE" --release "$REL" --no-enforce 2>&1)
  printf "%s\n" "$POUT" | sed "s/^/[EK-FINAL] kpatch| /"
  case "$POUT" in *PATCH_RC=0*) ;; *) fail kpatch_failed 9 ;; esac
  LOUT=$("$ELOAD" load "$D/mgr.patched.ko" "allow_shell=1" 2>&1)
  printf "%s\n" "$LOUT" | sed "s/^/[EK-FINAL] kload| /"
  case "$LOUT" in *LOAD_RC=0*) ;; *) fail kload_failed 10 ;; esac
  REG_ONLY=1
else
  # lateload：专门装载器是 ksu_stage.sh 本身（REGISTER_ONLY=0，走 --package-name 阶梯）
  REG_ONLY=0
fi

# ================= 注册管理器（stage）+ 强证据校验 ===================
# stage 只有在 ksud 自己输出 strict appid 确认行、或 fresh late-load 后内核参数回读严格等值时，才打印
#   EK_STAGE_REGISTERED mgr=<MGR> appid=<MGR或数字MUID> evidence=ksud_appid|kernel_param
# 仅 rc=0 / 仅 /proc/modules 里出现模块 / 仅 KSU_LOADED / 仅 [ksu] manager registered 字样一律不算。
SOUT=$(EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_KSUD_PATH="${BEST:-}" EXTRACTKIT_MGR_UID="${MUID:-}" \
  EXTRACTKIT_REGISTER_ONLY="$REG_ONLY" EXTRACTKIT_APP_ROOT="${EXTRACTKIT_APP_ROOT:-/data/app}" \
  EXTRACTKIT_STAGE="$STAGE" sh "$STAGE" 2>&1)
RC=$?
# 先对原始 stage 输出做校验，再统一加 [EK-FINAL] 前缀转发（加前缀后 stage 的任何行都不可能伪装成 EK_FINALIZE=）。
PROOF_OK=0
PROOF_APPID=
PROOF_EV=
if [ "$RC" = 0 ]; then
  PN=$(printf "%s\n" "$SOUT" | grep -c '^EK_STAGE_REGISTERED ')
  if [ "$PN" = 1 ]; then
    PL=$(printf "%s\n" "$SOUT" | grep '^EK_STAGE_REGISTERED ')
    if printf "%s\n" "$PL" | grep -Eq '^EK_STAGE_REGISTERED mgr=[^ ]+ appid=[^ ]+ evidence=(ksud_appid|kernel_param)$'; then
      PM=$(printf "%s\n" "$PL" | sed -n 's/^EK_STAGE_REGISTERED mgr=\([^ ]*\) appid=[^ ]* evidence=.*$/\1/p')
      PA=$(printf "%s\n" "$PL" | sed -n 's/^EK_STAGE_REGISTERED mgr=[^ ]* appid=\([^ ]*\) evidence=.*$/\1/p')
      PE=$(printf "%s\n" "$PL" | sed -n 's/^EK_STAGE_REGISTERED mgr=[^ ]* appid=[^ ]* evidence=\([^ ]*\)$/\1/p')
      if [ "$PM" = "$MGR" ]; then
        case "$PE" in ksud_appid|kernel_param) ;; *) PE= ;; esac
        if [ -n "$PE" ] && { [ "$PA" = "$MGR" ] || { [ -n "$MUID" ] && [ "$PA" = "$MUID" ]; }; }; then
          PROOF_OK=1; PROOF_APPID=$PA; PROOF_EV=$PE
        fi
      fi
    fi
  fi
fi
if [ -n "$SOUT" ]; then printf "%s\n" "$SOUT" | sed 's/^/[EK-FINAL] /'; fi
if [ "$RC" != 0 ]; then
  fail "stage_failed_rc_$RC" 16
fi
if [ "$PROOF_OK" != 1 ]; then
  say "stage rc=0 but no valid EK_STAGE_REGISTERED proof (mgr=$MGR muid=${MUID:-?}): rc0/module_live/manager-registered-text are NOT registration evidence"
  fail register_unverified 17
fi
say "stage proof ok mgr=$MGR appid=$PROOF_APPID evidence=$PROOF_EV"

# ================= 注册后恢复 enforce=1 并复验（唯一恢复点） ===================
if restore_enforce; then
  RESTORE_NEEDED=0
  say "enforce restored -> 1 (verified readback=1)"
else
  RESTORE_NEEDED=0
  say "enforce restore verification FAILED readback=$ENF_NOW (expected 1)"
  fail enforce_restore_failed 18
fi

say "OK mode=$MODE mgr=$MGR registered=verified evidence=$PROOF_EV enforce=1"
echo "EK_FINALIZE=OK mode=$MODE mgr=$MGR enforce=1 registered=verified"
exit 0
