#!/system/bin/sh
# 143204 的 root 侧收尾：由 uar 通过 UAR_POST_SH fork（uid 0 + permissive 窗口内）。
# 只调用 ek_finalize.sh（装载器 + 管理器注册 + enforce 恢复），结果写 post.result，再回收永挂的 uar。
D=${EK143204_DIR:-/data/local/tmp/ek143204}
OUT="$D/post.out"
RES="$D/post.result"
UP=$PPID
_bye() { kill -9 "$UP" 2>/dev/null; exit 0; }
trap _bye EXIT INT TERM HUP
say() { echo "$*" >> "$OUT" 2>/dev/null; }
say "[post] start uid=$(id -u 2>/dev/null) ppid=$UP enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
if [ "$(id -u 2>/dev/null)" != "0" ]; then
  say "[post] not root, abort"
  echo "POST_ABORT=not_root" > "$RES"
  exit 3
fi
if [ ! -f "$D/ek_finalize.sh" ]; then
  say "[post] finalize script missing"
  echo "POST_ABORT=finalize_missing" > "$RES"
  exit 4
fi
if [ ! -f "$D/ksu_stage.sh" ]; then
  say "[post] stage script missing"
  echo "POST_ABORT=stage_missing" > "$RES"
  exit 5
fi
FOUT=$(EXTRACTKIT_STAGE="$D/ksu_stage.sh" EXTRACTKIT_FIN_DIR="$D" EXTRACTKIT_MGR="${EXTRACTKIT_MGR:-com.sukisu.ultra}" \
  EXTRACTKIT_KO_NAME="${EXTRACTKIT_KO_NAME:-kernelsu}" EXTRACTKIT_LOADER="${EXTRACTKIT_LOADER:-lateload}" \
  EXTRACTKIT_APP_ROOT="${EXTRACTKIT_APP_ROOT:-/data/app}" sh "$D/ek_finalize.sh" 2>&1)
RC=$?
printf "%s\n" "$FOUT" >> "$OUT"
say "[post] finalize rc=$RC"
if [ "$RC" = 0 ] && grep -q "^\[fin\] EK_FINALIZE=OK " "$OUT" 2>/dev/null; then
  echo "POST_DONE=1 live=1 rc=0 why=-" > "$RES"
else
  echo "POST_DONE=1 live=0 rc=$RC why=finalize_rc_$RC" > "$RES"
fi
exit 0
