#!/system/bin/sh
# EK-97935 提权提交通道：只启动本链引擎并转发日志。
# 引擎在 uid=0 + enforce=0 后只调用 EXTRACTKIT_FINALIZE_SH；本脚本不注册、不装载、不恢复 enforce。
# 成功/失败后引擎父进程继续驻留以维持伪造对象；不要 kill 它，也不要重复执行同一内核状态。
WORK=${WORK:?}
BUNDLE=${BUNDLE:?}
LOG=$WORK/ek97935.log
RC_FILE=$WORK/ek97935.engine.rc
BIN=$BUNDLE/bin/ek97935
PROFILE=$BUNDLE/ek97935.profile
: > "$LOG" || exit 2
rm -f "$RC_FILE" "$RC_FILE.tmp"
echo "[EK-97935] launch engine=$BIN profile=$PROFILE"
# 提权后引擎 euid=0，uid=2000 的 shell 对 kill -0 会得到 EPERM；不能用信号探活。
# 由子 shell 托管引擎并把退出码写入完成标记：标记缺失才代表引擎仍在驻留。
( "$BIN" "$PROFILE" > "$LOG" 2>&1; printf '%s\n' "$?" > "$RC_FILE.tmp"; mv -f "$RC_FILE.tmp" "$RC_FILE" ) &
SUPERVISOR=$!
echo "[EK-97935] engine supervisor pid=$SUPERVISOR (parent stays parked after root window)"
LAST=0
ENGINE_RC=
drain() {
  _total=$(wc -l < "$LOG" 2>/dev/null | tr -d ' ')
  _total=${_total:-0}
  if [ "$_total" -gt "$LAST" ]; then
    tail -n "+$((LAST + 1))" "$LOG" 2>/dev/null | head -n $((_total - LAST))
    LAST=$_total
  fi
}
while :; do
  drain
  # 父引擎在最终器返回后继续驻留，最后一行会是 ENGINE_PARKED；
  # 所以判据必须扫描整个日志，不能只看最后一行。
  if grep -qE '^EK_FINALIZE=(OK|FAIL) |^EK97935_HOLD |^FINALIZER_FAIL ' "$LOG" 2>/dev/null; then
    sleep 0.2
    drain
    break
  fi
  _last=$(tail -n 1 "$LOG" 2>/dev/null)
  case "$_last" in
    EK97935_RESULT=*) break;;
  esac
  # 引擎退出（含崩溃/exec 失败）时完成标记才出现；root 后 EPERM 不再误判为退出。
  if [ -s "$RC_FILE" ]; then
    sleep 0.1
    drain
    ENGINE_RC=$(cat "$RC_FILE" 2>/dev/null | tr -d ' \r\n')
    break
  fi
  sleep 0.2
done
VERDICT=$(grep '^EK_FINALIZE=' "$LOG" 2>/dev/null | tail -n 1)
if printf '%s\n' "$VERDICT" | grep -qE '^EK_FINALIZE=OK mode=(kopatch|lateload) mgr=[^ ]+ enforce=1 registered=verified$'; then
  echo "EK97935_RESULT=OK"
  exit 0
fi
WHY=$(grep -E '^(EK_FINALIZE=FAIL |EK97935_HOLD |FINALIZER_FAIL )' "$LOG" 2>/dev/null | tail -n 1)
[ -n "$WHY" ] || WHY="engine_exit_without_root_window_or_finalizer_verdict engine_rc=${ENGINE_RC:-unknown}"
echo "EK97935_RESULT=FAIL why=$WHY"
exit 1
