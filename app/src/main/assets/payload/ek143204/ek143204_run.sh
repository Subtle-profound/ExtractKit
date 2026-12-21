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
# 9.692（审计 L-23）：KON 全仓没有生产端（只有这一个默认值），拿它去 grep
# /proc/modules 等于把「模块名恰好叫 kernelsu」当前提。改成与 ek99235_chain.sh:12
# 同一个口径：只用于显示，判活走 module_live()。
KON=${EK143204_KO_NAME:-kernelsu}
module_live() { grep -Eq '^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) ' /proc/modules 2>/dev/null; }
TO=${EK143204_TIMEOUT:-1500}
APP_ROOT=${EK143204_APP_ROOT:-/data/app}
UAR_SHA=__UAR_SHA__
PROFILE_SHA=__PROFILE_SHA__
POST_SHA=__POST_SHA__
STAGE_SHA=__STAGE_SHA__

say() { echo "$*"; }
fail() { echo "EK143204_RESULT=FAIL ok=0 why=$1"; exit "$2"; }

if module_live; then
  say "· 内核模块已加载，跳过载荷"
  echo "EK143204_RESULT=OK ok=1 root=1 ksud=1 mgr=already why=-"
  echo "[+] ksu ready"
  exit 0
fi

[ -x "$D/uar" ] || fail uar_not_executable 11
[ -f "$D/profile.json" ] || fail profile_missing 12
[ -f "$D/post.sh" ] || fail post_missing 13
[ -f "$D/ksu_stage.sh" ] || fail stage_missing 14
[ -f "$D/ek_finalize.sh" ] || fail finalize_missing 15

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
EXTRACTKIT_LOADER="${EK143204_LOADER:-lateload}"
EXTRACTKIT_STAGE="$D/ksu_stage.sh"
EXTRACTKIT_FIN_DIR="$D"
EK143204_DIR="$D"
# 9.693（审计 L-15，复核后降级为诊断）：uar 的 ksud_late_load() 一旦看到 UAR_POST_SH（上面
# 已导出）就直接 fork 我们的 post.sh 并提前返回，编译期默认包名 me.yuki.fina
# （lateload.inc:12）根本走不到，所以不存在「先按错包名注册一遍」。但 uar.c:1686 的
# resolve_manager() 在启动时就会跑，缺 UAR_MANAGER 时它按 me.yuki.fina 解析失败并打一行
# manager resolve failed —— 补上真包名，日志才不会被这行误导。
UAR_MANAGER="$MGR"
export EXTRACTKIT_MGR EXTRACTKIT_KO_NAME EXTRACTKIT_APP_ROOT EXTRACTKIT_LOADER EXTRACTKIT_STAGE EXTRACTKIT_FIN_DIR EK143204_DIR UAR_MANAGER

"$D/uar" --profile "$D/profile.json" >>"$D/uar.log" 2>&1 &
UP=$!
say "· uar pid=$UP  log=$D/uar.log"

# 9.683：uar 的日志要边跑边转出来（它成功后会永远停在 pause()，以前只能等超时
# 再看最后 60 行）。按「已完整的行」增量推送，末行没换行时留到下一轮，避免把一行
# 拆成两条。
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
# uar 的永久失败点都是「打一行标记再 for(;;) pause()」。见到这些标记说明它已经
# 不会再有任何进展，立刻收尾，不再空等 timeout。
_term() {
  grep -m1 -E "^(LEAK_FAIL|CRED_LEAK_FAIL|(PROOF_)?WRITE_FAIL |(VERIFY|GATE|VIEW)_FAIL )" "$D/uar.log" 2>/dev/null
}

i=0
LIVE=0
EARLY=
while [ "$i" -lt "$TO" ]; do
  [ -f "$D/post.result" ] && break
  _stream
  _t=$(_term)
  if [ -n "$_t" ]; then
    EARLY=$(echo "$_t" | cut -d" " -f1 | tr "A-Z" "a-z")
    say "· uar 已终止：$_t（不再空等）"
    break
  fi
  if [ ! -d "/proc/$UP" ]; then EARLY=uar_exited; break; fi
  i=$((i + 1))
  if [ $((i % 10)) -eq 0 ]; then
    say "· 等待 ${i}s：$(tail -n 1 "$D/uar.log" 2>/dev/null)"
  fi
  sleep 1
done
_stream
_flush

if [ -f "$D/post.out" ]; then
  tail -n 40 "$D/post.out" 2>/dev/null | sed "s/^/[post] /"
fi

kill -9 "$UP" 2>/dev/null
LIVE=0
grep -q "^POST_DONE=1 live=1 " "$D/post.result" 2>/dev/null && module_live && LIVE=1

# 9.692（审计 L-19）：原先判 grep -q "appid"，而 ksu_stage.sh:734/739-740 的
# 失败输出同样含 appid（"appid lines seen=0" / "manager appid NOT re-registered"），
# 于是注册失败也被记成 crowned。只认三条成功标记：
#   [ksu] manager registered: <pkg>            （REGISTER_ONLY 支）
#   [ksu] manager registered by re-load: <pkg>  （卸载重载支）
#   [ksu] late-load ladder ok=1 winner=[... --package-name ...]  （阶梯用了我们的包名）
# 阶梯赢了但没带 --package-name 时模块在、管理器却是载荷默认值：记 loaded_unpinned。
MGR_STATE=unverified
if [ -f "$D/post.out" ]; then
  if grep -qE '\[ksu\] (manager registered(: | by re-load: )|late-load ladder ok=1 winner=\[[^]]*--package-name)' "$D/post.out" 2>/dev/null; then
    MGR_STATE=crowned
  elif grep -q "EK_FINALIZE=FAIL" "$D/post.out" 2>/dev/null; then
    MGR_STATE=unverified
  fi
fi

if [ "$LIVE" = 1 ]; then
  _id=$(id -u 2>/dev/null)
  say "· 模块已加载（modprobe 判据 /proc/modules）"
  echo "EK143204_RESULT=OK ok=1 root=1 ksud=1 mgr=$MGR_STATE why=- shell_uid=$_id"
  echo "[+] ksu ready"
  exit 0
fi

if [ -f "$D/post.result" ]; then
  _why=$(sed -n "s/^POST_ABORT=//p" "$D/post.result" 2>/dev/null | head -n 1)
  # 9.692（审计 L-12）: post.sh 现在把 ksu_stage 的退出码与原因写进 POST_DONE 行；
  # 原来这里只认 POST_ABORT=，注册失败（rc=3/4/5/6/7）全被显示成 timeout。
  [ -n "$_why" ] || _why=$(sed -n "s/^POST_DONE=.*why=//p" "$D/post.result" 2>/dev/null | head -n 1)
  [ "$_why" = "-" ] && _why=
else
  _why=
fi
[ -n "$_why" ] || _why=${EARLY:-timeout}
# 9.688（m11708）：uar 已还原成上游字节，9.684–9.687 的准备阶段自检与热过滤器探针
# 都下架了，所以这里不再把 leak_fail 改写成「准备阶段做不到」—— 上游只会在
# 打穿失败时打 LEAK_FAIL/CRED_LEAK_FAIL，那两种就是真的「漏洞没打穿」。
say "· 失败原因：$_why"
echo "EK143204_RESULT=FAIL ok=0 why=$_why"
exit 30
