#!/system/bin/sh
# EK-143204 第五条链的驱动脚本（以 shell uid 2000 运行）。
#
# 分工：uar 只负责把内核打穿（uid 0 + 满 caps），KernelSU 由 root 子进程
# ek143204_post.sh 跑 stage/ksu_stage.sh 完成。uar 成功后会停在 pause() 里不退出，
# 所以回收它只能靠 post（uid 0 才能 kill uid 0）。
#
# 四个 sha 由 App 渲染时按本次推送的字节填成字面量；任何一处不符立即放弃，
# 不等 uar 起来才发现 profile 被换过。

D=${EK143204_DIR:-/data/local/tmp/ek143204}
MGR=${EK143204_MGR:-com.sukisu.ultra}
KON=${EK143204_KO_NAME:-kernelsu}
TO=${EK143204_TIMEOUT:-1500}
APP_ROOT=${EK143204_APP_ROOT:-/data/app}
UAR_SHA=__UAR_SHA__
PROFILE_SHA=__PROFILE_SHA__
POST_SHA=__POST_SHA__
STAGE_SHA=__STAGE_SHA__

say() { echo "$*"; }
fail() { echo "EK143204_RESULT=FAIL ok=0 why=$1"; exit "$2"; }

if grep -q "^$KON " /proc/modules 2>/dev/null; then
  say "· 内核模块已加载，跳过载荷"
  echo "EK143204_RESULT=OK ok=1 root=1 ksud=1 mgr=already why=-"
  exit 0
fi

[ -x "$D/uar" ] || fail uar_not_executable 11
[ -f "$D/profile.json" ] || fail profile_missing 12
[ -f "$D/post.sh" ] || fail post_missing 13
[ -f "$D/ksu_stage.sh" ] || fail stage_missing 14

_sha() { sha256sum "$1" 2>/dev/null | cut -d" " -f1; }
_got=$(_sha "$D/uar")
[ "$_got" = "$UAR_SHA" ] || fail "uar_tampered:$_got" 21
_got=$(_sha "$D/profile.json")
[ "$_got" = "$PROFILE_SHA" ] || fail "profile_tampered:$_got" 22
_got=$(_sha "$D/post.sh")
[ "$_got" = "$POST_SHA" ] || fail "post_tampered:$_got" 23
_got=$(_sha "$D/ksu_stage.sh")
[ "$_got" = "$STAGE_SHA" ] || fail "stage_tampered:$_got" 24

say "· profile: $(sed -n 's/.*"release": *"\([^"]*\)".*/\1/p' "$D/profile.json" 2>/dev/null)"
say "· kernel: $(uname -r)"
say "· manager: $MGR   ko: $KON   timeout: ${TO}s"

rm -f "$D/post.out" "$D/post.result" "$D/uar.log"
UAR_POST_SH="$D/post.sh"
export UAR_POST_SH
EXTRACTKIT_MGR="$MGR"
EXTRACTKIT_KO_NAME="$KON"
EXTRACTKIT_APP_ROOT="$APP_ROOT"
EK143204_DIR="$D"
export EXTRACTKIT_MGR EXTRACTKIT_KO_NAME EXTRACTKIT_APP_ROOT EK143204_DIR

"$D/uar" --profile "$D/profile.json" >>"$D/uar.log" 2>&1 &
UP=$!
say "· uar pid=$UP  log=$D/uar.log"

i=0
LIVE=0
while [ "$i" -lt "$TO" ]; do
  if grep -q "^$KON " /proc/modules 2>/dev/null; then LIVE=1; break; fi
  [ -f "$D/post.result" ] && break
  if [ ! -d "/proc/$UP" ]; then break; fi
  i=$((i + 1))
  if [ $((i % 10)) -eq 0 ]; then
    say "· 等待 ${i}s：$(tail -n 1 "$D/uar.log" 2>/dev/null)"
  fi
  sleep 1
done

if [ -f "$D/uar.log" ]; then
  tail -n 60 "$D/uar.log" 2>/dev/null | sed "s/^/[uar] /"
fi
if [ -f "$D/post.out" ]; then
  tail -n 40 "$D/post.out" 2>/dev/null | sed "s/^/[post] /"
fi

kill -9 "$UP" 2>/dev/null
if [ "$LIVE" != 1 ] && grep -q "^$KON " /proc/modules 2>/dev/null; then LIVE=1; fi

MGR_STATE=unverified
if [ -f "$D/post.out" ] && grep -q "appid" "$D/post.out" 2>/dev/null; then MGR_STATE=crowned; fi

if [ "$LIVE" = 1 ]; then
  _id=$(id -u 2>/dev/null)
  say "· 模块已加载（modprobe 判据 /proc/modules）"
  echo "EK143204_RESULT=OK ok=1 root=1 ksud=1 mgr=$MGR_STATE why=- shell_uid=$_id"
  exit 0
fi

if [ -f "$D/post.result" ]; then
  _why=$(sed -n "s/^POST_ABORT=//p" "$D/post.result" 2>/dev/null | head -n 1)
else
  _why=
fi
[ -n "$_why" ] || _why=timeout
say "· 失败原因：$_why"
echo "EK143204_RESULT=FAIL ok=0 why=$_why"
exit 30
