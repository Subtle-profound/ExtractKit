#!/system/bin/sh
# EK-143204 第五条链驱动（以 shell uid 2000 运行）。
# 分工：uar 只负责把内核打穿到 uid=0（SELinux 0/1 均可，仅作诊断），随后停手，
# 由它 fork 的统一 finalizer（ek_finalize.sh）按所选装载器注册管理器并回读 enforce=1。
# 本脚本不装载、不注册、不写 enforce；只钉字节、起 uar、转发日志、按强证据给结论。

D=${EK143204_DIR:-/data/local/tmp/ek143204}
MGR=${EK143204_MGR:-com.sukisu.ultra}
KON=${EK143204_KO_NAME:-kernelsu}
TO=${EK143204_TIMEOUT:-1500}
APP_ROOT=${EK143204_APP_ROOT:-/data/app}
LOADER=${EK143204_LOADER:-lateload}
ENGINE=${EK143204_ENGINE:-legacy}
UAR_SHA=__UAR_SHA__
PROFILE_SHA=__PROFILE_SHA__
STAGE_SHA=__STAGE_SHA__
FINALIZE_SHA=__FINALIZE_SHA__

say() { echo "$*"; }
fail() { say "· 失败：$1"; echo "EK143204_RESULT=FAIL ok=0 why=$1"; exit "$2"; }

case "$LOADER" in kopatch|lateload) ;; *) fail bad_loader 10 ;; esac
case "$ENGINE" in legacy|honor) ;; *) fail bad_engine 10 ;; esac
case "$TO" in ''|*[!0-9]*) fail bad_timeout 10 ;; esac
[ -x "$D/uar" ] || fail uar_not_executable 11
for f in profile.json ksu_stage.sh ek_finalize.sh; do
  [ -f "$D/$f" ] || fail "$(echo "$f" | tr '.' '_')_missing" 12
done
if [ "$LOADER" = kopatch ]; then
  [ -f "$D/ek-loader" ] || fail loader_missing 16
fi

_sha() { sha256sum "$1" 2>/dev/null | cut -d" " -f1; }
[ "$(_sha "$D/uar")" = "$UAR_SHA" ] || fail uar_tampered 21
[ "$(_sha "$D/profile.json")" = "$PROFILE_SHA" ] || fail profile_tampered 22
[ "$(_sha "$D/ksu_stage.sh")" = "$STAGE_SHA" ] || fail stage_tampered 24
[ "$(_sha "$D/ek_finalize.sh")" = "$FINALIZE_SHA" ] || fail finalize_tampered 25

say "· kernel: $(uname -r)"
say "· manager: $MGR   loader: $LOADER   ko: $KON   timeout: ${TO}s"
rm -f "$D/uar.log"

# 统一 finalizer 只从继承环境取参数；窗口内不再有任何链内注册逻辑。
export EXTRACTKIT_LOADER="$LOADER"
export EXTRACTKIT_FIN_DIR="$D"
export EXTRACTKIT_STAGE="$D/ksu_stage.sh"
export EXTRACTKIT_MGR="$MGR"
export EXTRACTKIT_KO_NAME="$KON"
export EXTRACTKIT_APP_ROOT="$APP_ROOT"
export EXTRACTKIT_SYMS="${EXTRACTKIT_SYMS:-}"
export EK_FINALIZE_SH="$D/ek_finalize.sh"
unset EXTRACTKIT_REGISTER_ONLY EXTRACTKIT_ENFORCE_PATH EXTRACTKIT_PROBE_ONLY EXTRACTKIT_DRYRUN

if [ "$ENGINE" = honor ]; then
  set -- --profile "$D/profile.json" --hybrid
else
  set -- --profile "$D/profile.json"
fi
"$D/uar" "$@" >>"$D/uar.log" 2>&1 &
UP=$!
say "· uar pid=$UP  log=$D/uar.log"

ULIN=0
UOFF=0
_stream() {
  [ -f "$D/uar.log" ] || return 0
  _ln=$(wc -l <"$D/uar.log" 2>/dev/null | tr -d " ")
  [ -n "$_ln" ] || return 0
  [ "$_ln" -gt "$ULIN" ] || return 0
  tail -n "+$((ULIN + 1))" "$D/uar.log" 2>/dev/null | sed "s/^/[uar] /"
  ULIN=$_ln
  UOFF=$(head -n "$ULIN" "$D/uar.log" 2>/dev/null | wc -c | tr -d " ")
}
_flush() {
  [ -f "$D/uar.log" ] || return 0
  _fsz=$(wc -c <"$D/uar.log" 2>/dev/null | tr -d " ")
  [ -n "$_fsz" ] || return 0
  [ "$_fsz" -gt "$UOFF" ] || return 0
  tail -c "+$((UOFF + 1))" "$D/uar.log" 2>/dev/null | sed "s/^/[uar] /"
  UOFF=$_fsz
}
# uar 的永久失败点都是「打标记后 pause」；finalizer 失败也只打一条 EK_FINALIZE=FAIL。
_term() {
  grep -m1 -E '(^| )(PARK reason=|FINALIZER_(UNAVAILABLE|ENV_FAIL|FORK_FAIL|EXEC_FAIL))|^(CHAIN_FAIL|FINALIZER_FAIL|LEAK_FAIL|CRED_LEAK_FAIL|(PROOF_)?WRITE_FAIL |(VERIFY|GATE|VIEW)_FAIL |EK_FINALIZE=FAIL )' "$D/uar.log" 2>/dev/null
}
# 成功只需两项架构证据：统一 finalizer 实测 uid=0 并独立确认管理器模块存活，
# 随后回读 enforce=1。模块注册未完成时 finalizer 自己输出 FAIL，本脚本不猜测状态。
_ok() {
  grep -qE '^\[+\] window verified: uid=0 euid=0 enforce=[01] capeff=' "$D/uar.log" 2>/dev/null || return 1
  grep -qxF "EK_FINALIZE=OK mode=$LOADER mgr=$MGR enforce=1 registered=verified" "$D/uar.log" 2>/dev/null || return 1
  return 0
}

i=0
WHY=
while [ "$i" -lt "$TO" ]; do
  _stream
  _ok && break
  _t=$(_term)
  if [ -n "$_t" ]; then WHY=$(echo "$_t" | cut -c1-96); break; fi
  if [ ! -d "/proc/$UP" ]; then
    sleep 1
    _stream
    _ok || WHY=uar_exited
    break
  fi
  i=$((i + 1))
  if [ $((i % 10)) -eq 0 ]; then
    say "· 等待 ${i}s：$(tail -n 1 "$D/uar.log" 2>/dev/null)"
  fi
  sleep 1
done
_stream
_flush

if [ -z "$WHY" ] && _ok; then
  _appid=$(sed -n 's/^EK_FINALIZE=OK mode=[a-z]* mgr=.* appid=\([^ ]*\) .*/\1/p' "$D/uar.log" | head -n 1)
  say "· 强证据齐：uid=0 → finalizer($LOADER) → 管理器模块存活 → enforce=1 engine=$ENGINE"
  echo "EK143204_RESULT=OK ok=1 root=1 module_live=1 loader=$LOADER enforce=1 engine=$ENGINE why=-"
  exit 0
fi
[ -n "$WHY" ] || WHY=timeout
say "· 失败原因：$WHY"
WHY=$(echo "$WHY" | tr ' =' '__' | cut -c1-64)
echo "EK143204_RESULT=FAIL ok=0 why=$WHY"
exit 30
