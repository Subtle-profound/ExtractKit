#!/system/bin/sh
# EK-143204 的 root 侧收尾：内核已被打穿（uid 0 + 全 caps），这里只做三件事
#   1. 把 selinux 切到 permissive（ksu_stage.sh 只负责恢复，不负责打开）
#   2. 跑 stage/ksu_stage.sh 里那条 late-load 阶梯，盯 /proc/modules 判活
#   3. 结果落到 post.result，然后杀掉永挂的父进程（uar 在 pause 里不退出）
#
# 本脚本由 uar 通过 UAR_POST_SH fork 出来，uid 0，环境变量从 run.sh 继承。

D=${EK143204_DIR:-/data/local/tmp/ek143204}
OUT="$D/post.out"
RES="$D/post.result"
MGR=${EXTRACTKIT_MGR:-com.sukisu.ultra}
KON=${EXTRACTKIT_KO_NAME:-kernelsu}
APP_ROOT=${EXTRACTKIT_APP_ROOT:-/data/app}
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

if [ ! -f "$D/ksu_stage.sh" ]; then
  say "[post] stage script missing"
  echo "POST_ABORT=stage_missing" > "$RES"
  exit 4
fi

_e0=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$_e0" != "0" ]; then
  echo 0 > /sys/fs/selinux/enforce 2>/dev/null
  say "[post] enforce $_e0 -> $(cat /sys/fs/selinux/enforce 2>/dev/null)"
fi

EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_APP_ROOT="$APP_ROOT" sh "$D/ksu_stage.sh" >> "$OUT" 2>&1
RC=$?
say "[post] ksu_stage rc=$RC"

if grep -q "^$KON " /proc/modules 2>/dev/null; then
  echo "POST_DONE=1 live=1" > "$RES"
  say "[post] module live: $(grep -m1 "^$KON " /proc/modules 2>/dev/null)"
else
  echo "POST_DONE=1 live=0" > "$RES"
  say "[post] module missing"
fi

_e1=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$_e1" = "0" ]; then
  echo 1 > /sys/fs/selinux/enforce 2>/dev/null
  say "[post] enforce restored 0 -> $(cat /sys/fs/selinux/enforce 2>/dev/null)"
fi

exit 0
