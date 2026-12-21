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
# uar 在 KASLR 阶段把 slide 打进 uar.log；kopatch 重定位 ko 需要它。EXTRACTKIT_SYMS 由 App 随命令带入。
if [ -z "${EXTRACTKIT_SLIDE:-}" ]; then
  for lg in "${EXTRACTKIT_SLIDE_LOG:-}" "$D/uar.log"; do
    [ -n "$EXTRACTKIT_SLIDE" ] && break
    [ -n "$lg" ] && [ -f "$lg" ] || continue
    EXTRACTKIT_SLIDE=$(grep -o "slide *= *0x[0-9a-f]*" "$lg" 2>/dev/null | tail -n 1 | tr -d " " | cut -d= -f2)
  done
  [ -n "$EXTRACTKIT_SLIDE" ] && export EXTRACTKIT_SLIDE
fi
say "[post] syms=${EXTRACTKIT_SYMS:-none} slide=${EXTRACTKIT_SLIDE:-none}"
FOUT=$(EXTRACTKIT_STAGE="$D/ksu_stage.sh" EXTRACTKIT_FIN_DIR="$D" EXTRACTKIT_MGR="${EXTRACTKIT_MGR:-com.sukisu.ultra}" \
  EXTRACTKIT_KO_NAME="${EXTRACTKIT_KO_NAME:-kernelsu}" EXTRACTKIT_LOADER="${EXTRACTKIT_LOADER:-lateload}" \
  EXTRACTKIT_SYMS="${EXTRACTKIT_SYMS:-}" EXTRACTKIT_SLIDE="${EXTRACTKIT_SLIDE:-}" \
  EXTRACTKIT_APP_ROOT="${EXTRACTKIT_APP_ROOT:-/data/app}" sh "$D/ek_finalize.sh" 2>&1)
RC=$?
printf "%s\n" "$FOUT" >> "$OUT"
say "[post] finalize rc=$RC"
# 成功只看模块是否真的在 /proc/modules；finalize rc 和 appid 字串只做诊断。
if grep -Eq "^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) " /proc/modules 2>/dev/null; then
  echo "POST_DONE=1 live=1 rc=$RC why=module_live" > "$RES"
else
  echo "POST_DONE=1 live=0 rc=$RC why=module_absent" > "$RES"
fi
exit 0
