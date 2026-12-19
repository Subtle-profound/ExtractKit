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

# 9.692（审计 L-23）: 模块名不能只看 $KON —— late-load 装进来的模块名由管理器决定
# （kernelsu / ksud / ksu ...），与 run.sh 用同一个判据。
module_live() { grep -Eq '^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) ' /proc/modules 2>/dev/null; }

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

# 9.693（审计 L-13）：ksu_stage.sh 找 ksud 只有两个入口 —— hint 文件 /data/local/tmp/ksu.cli
# 与 EXTRACTKIT_KSUD_PATH，而全仓没有 hint 的写者（uar 是上游字节，改不了），stage 自己
# execve 之后 caps 又被清空，她那条 ls /data/app 扫描必然失败。这里是 uid 0、仍以 root
# 身份、读得动管理器 lib 的最后机会：把 CLI 路径直接交给她，注册就不用再猜。
# 打分与 ek53361_post.sh 的 ksu_score_of / Kotlin 侧 managerSoScore 同口径。
_libd=
_apk=$(pm path "$MGR" 2>/dev/null | head -n 1 | sed -e 's/^package://')
[ -n "$_apk" ] && _libd=$(dirname "$_apk")/lib/arm64
_kbest=
_kscore=0
if [ -n "$_libd" ] && [ -d "$_libd" ]; then
  for _f in "$_libd"/*.so; do
    [ -f "$_f" ] || continue
    [ "$(head -c 4 "$_f" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')" = "7f454c46" ] || continue
    _s=0
    grep -qa 'kernelsu\.ko' "$_f" 2>/dev/null && _s=$((_s + 6))
    grep -qa 'late-load' "$_f" 2>/dev/null && _s=$((_s + 5))
    case "${_f##*/}" in *ksud*) _s=$((_s + 4)) ;; *kernelsu*) _s=$((_s + 3)) ;; *ksu*) _s=$((_s + 1)) ;; esac
    if [ "$_s" -ge 8 ]; then _kbest=$_f; _kscore=$_s; fi
  done
fi
# 管理器 uid：stage 里的 stat -c %u /data/data/<pkg> 在无 CAP_DAC_OVERRIDE 时读不到 0700 的
# 家目录，问包管理器要（同样只需要 root 身份）。
_mguid=$(dumpsys package "$MGR" 2>/dev/null | sed -n 's/.*userId=\([0-9][0-9]*\).*/\1/p' | head -n 1)
say "[post] ksud hint=${_kbest:-none} score=${_kscore:-0} lib=${_libd:-?} mgr_uid=${_mguid:-?}"

_e0=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$_e0" != "0" ]; then
  echo 0 > /sys/fs/selinux/enforce 2>/dev/null
  say "[post] enforce $_e0 -> $(cat /sys/fs/selinux/enforce 2>/dev/null)"
fi

# 9.693（审计 L-13/L-16）：把上面扫到的 ksud 路径与管理器 uid 一起交给 stage —— 它自己
# 那条「execve 之后 ls /data/app」的发现路径在本机恒失败，靠猜只能停在 ko_ok 但注册不了。
EXTRACTKIT_MGR="$MGR" EXTRACTKIT_KO_NAME="$KON" EXTRACTKIT_APP_ROOT="$APP_ROOT" \
  EXTRACTKIT_KSUD_PATH="${_kbest:-}" EXTRACTKIT_MGR_UID="${_mguid:-}" \
  sh "$D/ksu_stage.sh" >> "$OUT" 2>&1
RC=$?
say "[post] ksu_stage rc=$RC"

# 9.692（审计 L-12）: 原来只写 live=0/1，把 ksu_stage 的退出码丢了 —— run.sh 只读
# POST_ABORT=，于是注册失败（rc=3/4/5/6/7）统统显示成 timeout。这里把 rc 与可读的
# 失败原因一起写进 post.result，run.sh 直接引用。
if module_live; then
  echo "POST_DONE=1 live=1 rc=$RC why=-" > "$RES"
  say "[post] module live: $(grep -m1 -E '^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) ' /proc/modules 2>/dev/null)"
else
  if [ "$RC" = 0 ]; then _w=stage_ran_not_live; else _w=stage_rc_$RC; fi
  echo "POST_DONE=1 live=0 rc=$RC why=$_w" > "$RES"
  say "[post] module missing rc=$RC why=$_w"
fi

_e1=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$_e1" = "0" ]; then
  echo 1 > /sys/fs/selinux/enforce 2>/dev/null
  say "[post] enforce restored 0 -> $(cat /sys/fs/selinux/enforce 2>/dev/null)"
fi

exit 0
