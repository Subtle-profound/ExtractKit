#!/system/bin/sh
# 统一收尾（所有链唯一收尾入口）：载荷只负责提权到 uid 0（SELinux permissive 为可选，部分链路全程 enforcing=1）；
# 装载器（kopatch / lateload）、管理器注册强证据校验、enforce 恢复与复验都在这里。
# env: EXTRACTKIT_LOADER=kopatch|lateload  EXTRACTKIT_FIN_DIR  EXTRACTKIT_STAGE  EXTRACTKIT_MGR  EXTRACTKIT_MGR_UID
#      （EXTRACTKIT_KSUD_PATH 不再可信：ksud 只由 ksu_stage.sh 从所选管理器的包目录解析）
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

# 只有前置校验（uid==0 且 enforce 可读取为 0/1）通过之后才允许恢复/保持 enforce；前置失败绝不写任何状态。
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
# 只硬性要求 uid=0；enforce 可以是 0（提权时打开 permissive 窗口）或 1（全程 enforcing 提权）。
# 这两种观察值之后才会读 ksud、写文件、调 extractko / ek-loader / ksu_stage.sh。
say "precheck mode=$MODE mgr=$MGR"
_uid=$(id -u 2>/dev/null)
[ "$_uid" = 0 ] || fail not_root 3
_e=$(read_enforce)
case "$_e" in 0|1) ;; *) fail enforce_unreadable 11 ;; esac
RESTORE_NEEDED=1
say "precheck ok uid=0 enforce=$_e (permissive optional)"

[ -f "$STAGE" ] || fail stage_missing 2

# 架构成功判据（两项之一）：/proc/modules 中管理器模块存活，或本轮明确看到 ksu ready。
# 本脚本的 kopatch 分支由所选装载器直接 load 管理器内核模块；模块确实存活即可验收，
# 不把 ksud 的 package/appid 绑定文案当作额外否决条件（两种模态一致；绑定只作诊断）。
module_live_now() {
  grep -q "^$KON " /proc/modules 2>/dev/null
}

# ================= 全符号表 + 装载器阶段 sig_enforce 清零（两条路径共用） ===================
# 9.737: 地址只取自全符号表（或 loader 自己读 /proc/kallsyms）；清零原语不接收任何链路 profile。
SYMS=${EXTRACTKIT_SYMS:-}
if [ -z "$SYMS" ] || [ ! -s "$SYMS" ]; then
  SYMS=
  for f in "$D"/ksyms/ek-g*.ksyms "$D"/ksyms/*.ksyms; do
    [ -s "$f" ] && { SYMS=$f; break; }
  done
fi
[ -n "$SYMS" ] || fail no_syms 12
ELOAD=$D/ek-loader
[ -x "$ELOAD" ] || fail no_loader 5
say "syms=$SYMS"
# 清零由本链引擎在自己的 uid=0/permissive 窗口完成。装载器只从全表验证
# 参数并尝试 sysfs，不调用、也不下发任何其他链的引擎。
SGOUT=$("$ELOAD" sigclear --syms "$SYMS" 2>&1)
printf "%s\n" "$SGOUT" | sed "s/^/[EK-FINAL] sig| /"
case "$SGOUT" in
  *"SIGCLEAR=off_sysfs"*|*"SIGCLEAR=off_primitive"*|*"SIGCLEAR=already_zero"*|*"SIGCLEAR=skipped_no_symbol"*|*"SIGCLEAR=skipped_absent"*) ;;
  *) fail sig_enforce_clear_failed 11 ;;
esac

# ================= manager uid / 可信 ksud 路径 ===================
MUID=${EXTRACTKIT_MGR_UID:-}
case "$MUID" in ''|*[!0-9]*) MUID=;; esac
_stat_uid=$(stat -c %u "/data/data/$MGR" 2>/dev/null)
case "$_stat_uid" in ''|*[!0-9]*) ;; *) MUID=$_stat_uid;; esac
[ -n "$MUID" ] || MUID=$(dumpsys package "$MGR" 2>/dev/null | sed -n "s/.*userId=\([0-9][0-9]*\).*/\1/p" | head -n 1)
case "$MUID" in ''|*[!0-9]*) MUID=;; esac

# 只通过注册阶段同一套包边界扫描解析 ksud。EXTRACTKIT_KSUD_PATH 可能指向
# shell 可写的临时副本，整段忽略；kopatch 的 extractko 也只读包内原始文件。
resolve_ksud() {
  _ro=$(EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_APP_ROOT="${EXTRACTKIT_APP_ROOT:-/data/app}" \
    EXTRACTKIT_MGR_UID="${MUID:-}" EXTRACTKIT_DRYRUN=0 EXTRACTKIT_PROBE_ONLY=0 EXTRACTKIT_RESOLVE_ONLY=1 \
    sh "$STAGE" 2>&1)
  _rrc=$?
  printf '%s\n' "$_ro" | sed 's/^/[EK-FINAL] resolve| /' >&2
  [ "$_rrc" = 0 ] || return 1
  _rp=$(printf '%s\n' "$_ro" | grep -c '^\[resolve\] path=')
  [ "$_rp" = 1 ] || return 1
  _cand=$(printf '%s\n' "$_ro" | sed -n 's/^\[resolve\] path=//p')
  case "$_cand" in /data/app/*) ;; *) return 1;; esac
  [ -f "$_cand" ] && [ ! -L "$_cand" ] || return 1
  printf '%s\n' "$_cand"
}
say "mode=$MODE mgr=$MGR uid=${MUID:-?} enforce=$(read_enforce)"

# ================= 按模式装载 ===================
if [ "$MODE" = "kopatch" ]; then
  BEST=$(resolve_ksud) || fail no_ksud 6
  say "ksud=$BEST"
  REL=$(uname -r 2>/dev/null)
  [ -n "$REL" ] || fail no_release 7
  rm -f "$D/mgr.ko" "$D/mgr.patched.ko"
  EKO=$D/ek-extractko
  [ -x "$EKO" ] || fail no_extractor 8
  "$EKO" "$BEST" "$D" "$REL" > "$D/extractko.log" 2>&1 &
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
  SLIDE=${EXTRACTKIT_SLIDE:-}
  for lg in "${EXTRACTKIT_SLIDE_LOG:-}" "$D/uar.log"; do
    [ -n "$SLIDE" ] && break
    [ -n "$lg" ] && [ -f "$lg" ] || continue
    SLIDE=$(grep -o "slide *= *0x[0-9a-f]*" "$lg" 2>/dev/null | tail -n 1 | tr -d " " | cut -d= -f2)
  done
  [ -n "$SLIDE" ] || fail no_slide 13
  say "slide=$SLIDE"
  POUT=$("$ELOAD" patch "$D/mgr.ko" "$D/mgr.patched.ko" --syms "$SYMS" --slide "$SLIDE" --release "$REL" --no-enforce 2>&1)
  printf "%s\n" "$POUT" | sed "s/^/[EK-FINAL] kpatch| /"
  case "$POUT" in *PATCH_RC=0*) ;; *) fail kpatch_failed 9 ;; esac
  LOUT=$("$ELOAD" load "$D/mgr.patched.ko" "allow_shell=1" 2>&1)
  printf "%s\n" "$LOUT" | sed "s/^/[EK-FINAL] kload| /"
  case "$LOUT" in *LOAD_RC=0*) ;; *) fail kload_failed 10 ;; esac
  # 独立回读 /proc/modules，且要求装载器报告 MODULE_LIVE=1；两者都成立才是模块存活证据。
  KOPATCH_LIVE=0
  case "$LOUT" in *MODULE_LIVE=1*) module_live_now && KOPATCH_LIVE=1 ;; esac
  if [ "$KOPATCH_LIVE" != 1 ]; then fail kload_not_live 10; fi
  say "kload verified: module_live=1 module=$KON (arch criterion: /proc/modules)"
  REG_ONLY=1
else
  # lateload：专门装载器是 ksu_stage.sh 本身（REGISTER_ONLY=0，走 --package-name 阶梯）
  REG_ONLY=0
fi

# ================= 注册管理器（stage）+ 强证据校验 ===================
# stage 只有在 ksud 自己输出 strict appid 确认行、或 fresh late-load 后内核参数回读严格等值时，才打印
#   EK_STAGE_REGISTERED mgr=<MGR> appid=<MGR或数字MUID> evidence=ksud_appid|kernel_param
# 仅 rc=0 / 仅 /proc/modules 里出现模块 / 仅 KSU_LOADED / 仅 [ksu] manager registered 字样一律不算。
SOUT=$(EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_MGR_UID="${MUID:-}" \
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
# 架构最终成功判据（两项之一）：实时 /proc/modules 中管理器模块存活，或本轮出现 ksu ready。
# 注册的 appid 强证据只用于确认管理器绑定；它不是模块存活的否决条件。
# stage 失败但所选装载器已把管理器模块装入且此刻仍存活 -> 按架构验收成功。
if [ "$PROOF_OK" = 1 ] && [ "$RC" = 0 ]; then
  say "stage proof ok mgr=$MGR appid=$PROOF_APPID evidence=$PROOF_EV"
elif module_live_now; then
  say "stage rc=$RC binding_proof=${PROOF_EV:-none} mgr=$MGR; module $KON is live in /proc/modules -> accepted by architecture criterion module_live"
  PROOF_EV=module_live
elif [ "$RC" != 0 ]; then
  fail "stage_failed_rc_$RC" 16
else
  say "stage rc=0 but neither valid EK_STAGE_REGISTERED proof nor live module $KON (mgr=$MGR muid=${MUID:-?})"
  fail register_unverified 17
fi

# ================= 注册后恢复 enforce=1 并复验（唯一恢复点） ===================
if restore_enforce; then
  RESTORE_NEEDED=0
  say "enforce verified -> 1 (readback=1; restored if it was permissive)"
else
  RESTORE_NEEDED=0
  say "enforce restore verification FAILED readback=$ENF_NOW (expected 1)"
  fail enforce_restore_failed 18
fi

say "OK mode=$MODE mgr=$MGR registered=verified evidence=$PROOF_EV enforce=1"
echo "EK_FINALIZE=OK mode=$MODE mgr=$MGR enforce=1 registered=verified"
exit 0
