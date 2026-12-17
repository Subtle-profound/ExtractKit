#!/system/bin/sh
# 9.542: 99235 (tracefs hist UAF) wrapper —— 装管理器走 99491 那套 ksu_stage.sh。
# App pushes ek99235 + profile + full 53361 engine (kaslrleak subcmd) + ksu_stage.sh, then runs
# this script. Harness cmd mode: five writes (ok_to_free / selinux permissive /
# real_cred / cred / restore), then in the uid0+permissive window runs ksu_stage.sh
# (管理器自家 ksud late-load, [ksu]/KSU_LOADED 前缀). 不再走 53361 post.sh。
D=/data/local/tmp/ek99235
H=$D/ek99235
PROF=$D/ek99235.profile
STAGE=/data/local/tmp/extract-kit/ksu_stage.sh
echo "EK99235_STAGE=start uid=$(id -u) kernel=$(uname -r)"
module_live() { grep -Eq '^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) ' /proc/modules 2>/dev/null; }
# 模块已经在即成功；预先加载时不要求再拿到 uid0、再跑一次 cmd 或再注册管理器。
if module_live; then
  echo "EK99235_RESULT=OK module_live=1 via=proc_modules already_live=1"
  echo "<<ek99235-eof>>"
  exit 0
fi

[ -x "$H" ] || { echo "EK99235_RESULT=FAIL why=no_harness"; exit 1; }
[ -s "$PROF" ] || { echo "EK99235_RESULT=FAIL why=no_profile"; exit 1; }
[ -f "$STAGE" ] || { echo "EK99235_RESULT=FAIL why=no_stage"; exit 1; }
mkdir -p "$D/ksyms" "$D/logs" 2>/dev/null

# 9.660: Android Rust targets do not compile the Linux uname fallback. Supply the
# exact release explicitly so profile matching works even when procfs is restricted.
if [ -z "${CVE99235_RELEASE:-}" ]; then
  KREL=$(uname -r 2>/dev/null)
  if [ -z "$KREL" ]; then
    echo "EK99235_RELEASE_MISSING=1"
    echo "EK99235_RESULT=FAIL why=no_kernel_release"
    echo "<<ek99235-eof>>"
    exit 78
  fi
  export CVE99235_RELEASE="$KREL"
fi
export CVE99235_PROFILE="$PROF"
export CVE99235_MODE=cmd
export CVE99235_CMD="sh $STAGE"
# 99491 那套 stage 的 env（harness cmd 继承这些变量进 permissive 窗口）
export EXTRACTKIT_MGR="${EK99235_MGR:-com.sukisu.ultra}"
export EXTRACTKIT_DRYRUN=0
export EXTRACTKIT_REGISTER_ONLY=0
export EXTRACTKIT_KO_NAME="${EK99235_KO_NAME:-kernelsu}"
export CVE99235_SLIDE_FILE="$D/slide"
rm -f "$D/slide" 2>/dev/null

# kaslrleak 多级 slide —— 99235 完全独立：主路 = 随包完整 53361 引擎的 kaslrleak 子命令
# （9.541 真机验证过能算出 slide；9.543 拆成独立小工具后 LTO 布局变、UAF 竞态漂移读不出
# report 3，故改回完整引擎）。99235 只走自己的引擎，绝不读其它链路共享的 slide 文件。
#   1) EK99235_SLIDE 环境变量（可选手动覆盖口，正常为空）
#   2) 完整引擎 kaslrleak 子命令（默认主路，失败重试 3 次；需要已就位的 kaslrleak.profile）
# 9.644：取消 SLIDE=auto 兜底 —— 两者都拿不到 slide 时立刻输出
# EK99235_KASLR_MISSING / EK99235_RESULT=FAIL why=no_kaslr 并退出，绝不空跑 harness。
# 与 Kotlin 侧 Ek99235.run 的 EK99235_NO_KASLR 前置门一致。
EK=$D/EK-53361
EPROF=$D/kaslrleak.profile
SLIDE="$EK99235_SLIDE"
if [ -z "$SLIDE" ] && [ -x "$EK" ] && [ -s "$EPROF" ]; then
  i=0
  while [ "$i" -lt 3 ]; do
    i=$((i+1))
    KOUT=$("$EK" --profile "$EPROF" kaslrleak 2>&1)
    if [ "$i" -eq 1 ]; then
      echo "EK99235_KASLRLEAK_BEGIN"
      echo "$KOUT"
      echo "EK99235_KASLRLEAK_END"
    fi
    SLIDE=$(echo "$KOUT" | grep -o "slide=0x[0-9a-f]*" | head -n 1 | cut -d= -f2)
    [ -n "$SLIDE" ] && break
    sleep 1
  done
  echo "EK99235_KASLRLEAK_TRIES=$i slide=${SLIDE:-absent}"
fi
if [ -z "$SLIDE" ]; then
  echo "EK99235_KASLR_MISSING=1 kernel=$(uname -r) reason=no_kaslr_profile_or_slide"
  echo "EK99235_RESULT=FAIL why=no_kaslr"
  echo "EK99235_STAGE=abort slide=absent"
  echo "<<ek99235-eof>>"
  exit 1
fi
echo "EK99235_STAGE=five_writes slide=$SLIDE"
"$H" "$SLIDE" 400 > "$D/harness.log" 2>&1
HRC=$?
cat "$D/harness.log" 2>/dev/null
FSLIDE=$(cat "$D/slide" 2>/dev/null | tr -d "[:space:]")
echo "EK99235_SLIDE=${FSLIDE:-$SLIDE}"

# 唯一成功认证：/proc/modules 里有 ksud/kernelsu。harness 的 uid/cmd 标记、KSU_LOADED
# 字面行和管理器注册只用于排查，不能把已经装入的模块判成失败。
if module_live; then
  echo "EK99235_RESULT=OK module_live=1 via=proc_modules"
else
  MISS=$(grep -m1 -E "^(KSU_MISSING|\[ksu\] FATAL)" "$D/harness.log" 2>/dev/null)
  WHY=${MISS:+why=$MISS}
  echo "EK99235_RESULT=FAIL module_live=0 harness_rc=$HRC $WHY"
fi
echo "EK99235_STAGE_TAIL_BEGIN"
tail -n 30 "$D/harness.log" 2>/dev/null
echo "EK99235_STAGE_TAIL_END"
echo "<<ek99235-eof>>"