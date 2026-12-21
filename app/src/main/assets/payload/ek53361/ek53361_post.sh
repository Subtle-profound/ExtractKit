#!/system/bin/sh
# 逐段对齐上游 harness/cve53361-post.sh（464 行）的顺序与判据，唯一替换：
# 上游的 /data/local/tmp/hb-manager-patched.ko 改成「引擎 extractko 从管理器自家 so
# 里按本机 KMI 抽出来的 $D/mgr.ko」，其余（stage ksud / patchko / loadko /
# 已 live 跳过 / ksud install 走 su 的 ksu 域 relabel / late-load 注册 / 恢复 enforcing）
# 与上游一一对应。
#
# 上游明确的两条前提，这里照搬：
#   · finit_module 只需要 CAP_SYS_MODULE（root child 的 cap 集里有），不需要 CAP_MAC_ADMIN
#   · relabel /data/adb/ksud 必须发生在 su 子进程（ksu 域）里，root child 自己做只会 EINVAL
PATH=/system/bin:/system/xbin:/data/adb/ksu/bin
D=/data/local/tmp/ek53361
MGR=__MGR__
KSO=__KSU_SO__
ENGINE=$D/EK-53361
DONE=$D/ksu.done
KO=""
#   管理器可能把模块叫 ksu / kernelsu_lkm（自家构建改名），写死 "^kernelsu " 判活永远报没装。
#   优先级：env EK53361_KO_NAME > profile 的 ksu_module_name > kernelsu；带 .ko 后缀自动剥。
KON=__KON__
if [ -z "$KON" ] && [ -f "$D/EK-53361.profile" ]; then
  KON=$(sed -n 's/^ksu_module_name=//p' "$D/EK-53361.profile" 2>/dev/null | head -n 1)
fi
[ -n "$KON" ] || KON=kernelsu
case "$KON" in *.ko) KON=${KON%.ko} ;; esac
#   路径就是注入面：profile 写 ksu_module_name=.* 会让计数匹配到全部模块，模块根本没装也
#   RESULT=OK root=1；写 ../../ 之类还能把 ls/cat 引到别的路径。只接受 [A-Za-z0-9_]，否则回退。
case "$KON" in
  *[!A-Za-z0-9_]*) echo "EK53361_KON_REJECT=$KON (not [A-Za-z0-9_]; falling back to kernelsu)"; KON=kernelsu ;;
esac
L=$D/post.log
: > "$L" 2>/dev/null || L=/data/local/tmp/ek53361_post.log
: > "$L" 2>/dev/null || L=/data/local/tmp/ek53361_post.pid.log
: > "$L" 2>/dev/null
ALLOW_SHELL=1
STATUS=1
FAIL_WHY=""
say() { echo "$@"; echo "$@" >> "$L" 2>/dev/null; }
#   否则上一轮没退干净的 post.sh（它继续用 >> "$L" 按路径追加）可以把旧行写回新目录，
#   新链再去 grep EK53361_KSU_RESULT=OK —— 本轮什么都没装也会报成功。
say "EK53361_POST_START ts=$(date +%s 2>/dev/null) pid=$$"
#   否则进度行会混进变量、把「返回值」污染成多行字符串。
logf() { echo "$@" >&2; echo "$@" >> "$L" 2>/dev/null; }


#   ksud late-load 末尾自己会 am force-stop + am start，但它把 Activity 写死成
#   me.weishu.kernelsu.ui.MainActivity（上游 tiann 的包名），而且不等待驱动就绪：拉起来的
#   那个进程把「未安装」缓存在进程里，杀掉重开才变「工作中」。
#   这里先 force-stop 掉它，再按 mgr 包名解析真实 LAUNCHER Activity 重启一次。
launch_mgr() {
  [ -n "$MGR" ] || return 0
  /system/bin/am force-stop "$MGR" >/dev/null 2>&1
  sleep 1
  A=$(/system/bin/cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "$MGR" 2>/dev/null | tail -n 1 | tr -d "\r")
  case "$A" in
    */*)
      say "EK53361_MGR_LAUNCH=resolve act=$A"
      /system/bin/am start -n "$A" >/dev/null 2>&1
      ;;
    *)
      say "EK53361_MGR_LAUNCH=fallback pkg=$MGR"
      /system/bin/monkey -p "$MGR" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || \
        /system/bin/am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "$MGR" >/dev/null 2>&1
      ;;
  esac
}

finish() {
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  say "EK53361_ENFORCE=$ENF"
  MOD=$(awk '{print $1}' /proc/modules 2>/dev/null | grep -Fxc -- "$KON")
  [ -n "$MOD" ] || MOD=0
  say "EK53361_MODULE_COUNT=$MOD"
  OK=0
  [ "$STATUS" -eq 0 ] && [ "$MOD" != "0" ] && OK=1
  say "EK53361_KSU_RESULT=$([ "$OK" = 1 ] && echo OK || echo FAIL) module=$MOD rc=$STATUS${FAIL_WHY:+ why=$FAIL_WHY}"
  [ -n "$FAIL_WHY" ] && say "EK53361_KSU_WHY=$FAIL_WHY"
  [ "$OK" -eq 1 ] && launch_mgr
  #   既读不到 post.log，也读不到 execprobe/postexec/credchild report，判据会误报 R4/R6。
  #   收尾一律放宽到 0644（/data/local/tmp 是 0771，别的 app 列不出目录）。
  #   先 chmod 再 touch DONE：chain.sh 是见到 DONE 就去 tail post.log 的，顺序反了会撞竞态。
  #   Unknown symbol / disagrees about version of symbol）。只在失败时抓，成功路径不加开销。
  if [ "$OK" -ne 1 ]; then
    { dmesg 2>/dev/null | tail -n 80 | grep -iE "kernelsu|ksu|module|vermagic|unknown symbol|disagrees|Exec format" || echo "(dmesg: no matching lines)"; } > "$D/dmesg.txt" 2>&1
    say "EK53361_DMESG_FILE=$D/dmesg.txt lines=$(wc -l < "$D/dmesg.txt" 2>/dev/null)"
  fi
  chmod a+r "$L" 2>/dev/null
  for _ev in /data/local/tmp/execprobe_*.txt /data/local/tmp/postexec_*.txt /data/local/tmp/credchild_*.txt "$D"/*.ko "$D"/extract.log "$D"/dmesg.txt; do
    [ -f "$_ev" ] && chmod a+r "$_ev" 2>/dev/null
  done
  touch "$DONE"
  exit $((1 - OK))
}

#   随包 ksud 3.3.2 没有 `dynamic set-uid` 子命令（对 cleanroom 二进制的字符串取证：无 set-uid、
#   无 Crowning），而参考套件在注释里写的判据是 "Crowning manager: <pkg>(uid=<uid>)" —— 这颗 ko
#   v3.3.2 模块里与认领有关的打印只有三处：
#     KernelSU: Crowning manager: uid=%d
#     KernelSU: packages.list detected: %d
#     KernelSU: %s: open /data/system/packages.list failed: %ld
#   do_track_throne() 用的是 finit_module 那个进程的 cred；53361 的 root child 只有
#   SETUID/FSETID/FOWNER/SYS_MODULE（没有 CAP_DAC_OVERRIDE），读 0640 的 packages.list 得
#   EACCES(-13) ⇒ 永不 crowning ⇒ su 能用、管理器 UI 一直「未安装」。
#   下面这段只读 dmesg，不改任何状态；唯一会碰 packages.list 的是 3.7 的借窗，且无条件恢复原 mode。
MGR_DMSG="$D/dmesg.mgr.log"
MGR_STATE=unprobed
MGR_UID_SEEN=""
MGR_KMSG=""
MGR_PROBE_SRC=""
MGR_PLF=""
MGR_PLM=""

# packages.list 的原 mode 恢复：幂等，EXIT / INT / TERM / HUP 都会走到（见下面 trap）。
mgr_pl_restore() {
  [ -n "$MGR_PLF" ] || return 0
  _f=$MGR_PLF; _m=$MGR_PLM
  MGR_PLF=""; MGR_PLM=""
  chmod "$_m" "$_f" 2>/dev/null
  _now=$(stat -c '%a' "$_f" 2>/dev/null)
  if [ "$_now" != "$_m" ]; then
    for _su in /data/adb/ksu/bin/su /system/bin/su; do
      [ -x "$_su" ] || continue
      /system/bin/timeout 15 "$_su" -c "chmod $_m '$_f'" >/dev/null 2>&1
      _now=$(stat -c '%a' "$_f" 2>/dev/null)
      [ "$_now" = "$_m" ] && break
    done
  fi
  say "EK53361_MGR_PLRESTORE=${_now:-unknown} want=$_m"
  return 0
}

mgr_dump_dmesg() {
  : > "$MGR_DMSG" 2>/dev/null || { MGR_PROBE_SRC=nofile; return 0; }
  if /system/bin/timeout 20 dmesg > "$MGR_DMSG" 2>/dev/null && [ -s "$MGR_DMSG" ]; then
    MGR_PROBE_SRC=direct; return 0
  fi
  for _su in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$_su" ] || continue
    if /system/bin/timeout 20 "$_su" -c 'dmesg' > "$MGR_DMSG" 2>/dev/null && [ -s "$MGR_DMSG" ]; then
      MGR_PROBE_SRC=su; return 0
    fi
  done
  MGR_PROBE_SRC=none
  return 0
}

#   没有包名，所以判据只能落在 uid 上：给了 uid 就只数这一颗，没给就数所有 crowning 行。
mgr_crown_count() {
  _want=$1
  mgr_dump_dmesg
  if [ -n "$_want" ] && [ "$_want" != "0" ]; then
    grep -F "Crowning manager:" "$MGR_DMSG" 2>/dev/null | grep -Fc "uid=$_want"
  else
    grep -Fc "Crowning manager:" "$MGR_DMSG" 2>/dev/null
  fi
}

mgr_write_state() {
  _sf=$D/mgr.state
  {
    echo "state=$MGR_STATE"
    echo "pkg=$MGR"
    echo "uid=${MGR_UID_SEEN:-none}"
    echo "src=$MGR_PROBE_SRC"
    echo "kmsg=$MGR_KMSG"
    echo "retry=${MGR_RETRY:-none}"
    echo "ts=$(date +%s 2>/dev/null)"
  } > "$_sf" 2>/dev/null
  chmod a+r "$_sf" 2>/dev/null
}

# 认领态只有三种可归因结论 + 两种「查不到」：
#   crowned        内核打出本 pkg 的 crowning 行（唯一正面证据）
#   denied13       内核明确报了 packages.list 打不开（-13）：su 能用但管理器认不到的原因
#   detected_only  看到 "packages.list detected"，但没有任何 crowning / 失败行
#   no_evidence    抓到了 dmesg，但三处打印都没有
#   no_dmesg / no_mgr   拿不到 dmesg / 本轮没有 mgr 包名
mgr_probe() {
  MGR_STATE=unprobed; MGR_UID_SEEN=""; MGR_KMSG=""
  if [ -z "$MGR" ]; then
    MGR_STATE=no_mgr; MGR_PROBE_SRC=skipped
  else
    mgr_dump_dmesg
    case "$MGR_PROBE_SRC" in
      none|nofile) MGR_STATE=no_dmesg ;;
      *)
        _c=$(grep -F "Crowning manager:" "$MGR_DMSG" 2>/dev/null | tail -n 1)
        _cu=$(printf '%s' "$_c" | awk -F'uid=' 'NF>1{print $2+0}')
        _d=$(grep -F "open /data/system/packages.list failed" "$MGR_DMSG" 2>/dev/null | tail -n 1)
        _p=$(grep -F "packages.list detected" "$MGR_DMSG" 2>/dev/null | tail -n 1)
        if [ -n "$_c" ]; then
          MGR_KMSG=$_c
          MGR_UID_SEEN=$_cu
          case "$MGR_APPID" in
            ''|*[!0-9]*) MGR_STATE=crowned ;;
            0) MGR_STATE=crowned ;;
            *) [ "$_cu" = "$MGR_APPID" ] && MGR_STATE=crowned || MGR_STATE=crowned_other_uid ;;
          esac
        elif [ -n "$_d" ]; then
          MGR_STATE=denied13; MGR_KMSG=$_d
        elif [ -n "$_p" ]; then
          MGR_STATE=detected_only; MGR_KMSG=$_p
        else
          MGR_STATE=no_evidence
          MGR_KMSG=$(grep -F "KernelSU" "$MGR_DMSG" 2>/dev/null | tail -n 1)
        fi
        ;;
    esac
  fi
  say "EK53361_MGR_STATE=$MGR_STATE pkg=${MGR:-none} uid=${MGR_UID_SEEN:-none} src=$MGR_PROBE_SRC"
  [ -n "$MGR_KMSG" ] && say "EK53361_MGR_KMSG=$(printf '%s' "$MGR_KMSG" | head -c 200)"
  mgr_write_state
}

#   原脚本全文没有 trap，唯一一次「写回 1」在文件末尾；但早退点有六个（pin 不匹配、
#   没有 permissive 窗口、MGR 缺失、缺 sig_enforce 锚点、引擎拒绝、late-load 装不上），
#   每个都直接调 finish（内部 exit），失败就把整机留在 SELinux permissive。
#   这里做成幂等函数 + EXIT trap：成功 / 失败 / 被 kill 三种路径都会写回 1。
ENF_DONE=""
ENF_RESTORED=""
restore_enforcing() {
  [ -n "$ENF_DONE" ] && return 0
  _now=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  if [ "$_now" = "1" ]; then ENF_DONE=1; ENF_RESTORED=already; return 0; fi
  printf '1' > /sys/fs/selinux/enforce 2>/dev/null
  _n=0
  while [ "$_n" -lt 5 ]; do
    _now=$(cat /sys/fs/selinux/enforce 2>/dev/null)
    [ "$_now" = "1" ] && break
    _n=$((_n + 1))
    sleep 1
  done
  if [ "$_now" = "1" ]; then
    ENF_DONE=1; ENF_RESTORED=1
    say "EK53361_ENFORCE_RESTORE=1"
    return 0
  fi
  # 直接写不进去（没权限 / 内核没这个节点）：用 su 再兜一次，仍不行就把结论留给 App 判。
  for _su in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$_su" ] || continue
    /system/bin/timeout 15 "$_su" -c 'setenforce 1' >/dev/null 2>&1
    if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ]; then
      ENF_DONE=1; ENF_RESTORED=1
      say "EK53361_ENFORCE_RESTORE=1 via=su"
      return 0
    fi
  done
  ENF_DONE=1; ENF_RESTORED=0
  say "EK53361_ENFORCE_RESTORE=0（仍为 permissive，需要人工 setenforce 1）"
  return 0
}
trap 'mgr_pl_restore; restore_enforcing' EXIT
# INT/TERM/HUP 下 trap 返回会继续执行后面的行，必须显式退出；EXIT trap 会再做一次幂等调用。
trap 'mgr_pl_restore; restore_enforcing; exit 143' INT TERM HUP
#   $D 必须是 0777（uid0 子进程没有 CAP_DAC_OVERRIDE，落盘/读回都要可写），
#   于是「写进去」到「被 exec」之间有一个同域应用可插手的窗口。期望值由 App 以字面量
#   渲染进本脚本（__ENGINE_SHA__ / __SIG_SHA__ / __KSUD_SHA__），攻击者改不了脚本本身，所以只能换字节，
#   一换即对不上。没有 sha256sum 的机器上只告警不拦（保持原行为），有则失败即中止。
PIN_FAIL=0
pin() {
  _want=$1; _f=$2; _lbl=$3
  #   没加引号，空串渲染后直接消失，位置参数整体左移 —— 实测把 "$D/EK-53361-SIG"
  #   当成期望值、把 "sig" 当成文件，于是每次运行都 abort。参数不足一律 fail-closed。
  if [ -z "$_lbl" ] || [ -z "$_f" ]; then
    PIN_FAIL=1; say "EK53361_PIN=badargs what=$_lbl file=$_f"
    return 0
  fi
  if [ -z "$_want" ]; then return 0; fi
  if [ ! -f "$_f" ]; then PIN_FAIL=1; say "EK53361_PIN=missing what=$_lbl file=$_f"; return 0; fi
  _got=$(sha256sum "$_f" 2>/dev/null | awk '{print $1}')
  if [ -z "$_got" ]; then _got=$(toybox sha256sum "$_f" 2>/dev/null | awk '{print $1}'); fi
  if [ -z "$_got" ]; then say "EK53361_PIN=unavailable what=$_lbl（本机没有 sha256sum，本轮不做字节校验）"; return 0; fi
  if [ "$_got" = "$_want" ]; then say "EK53361_PIN=ok what=$_lbl"; return 0; fi
  PIN_FAIL=1
  say "EK53361_PIN=mismatch what=$_lbl got=$_got want=$_want"
}
pin "__ENGINE_SHA__" "$ENGINE" engine
pin "__SIG_SHA__" "$D/EK-53361-SIG" sig
pin "__KSUD_SHA__" "$D/ksud" ksud
pin "__LOADER_SHA__" "$D/ek-loader" loader
if [ "$PIN_FAIL" -ne 0 ]; then
  FAIL_WHY=payload_tampered
  say "EK53361_PIN_ABORT=1（$D 里将被 exec 的字节与本轮下发的资产不一致，拒绝继续）"
  finish
fi

say "EK53361_KSU_START uid=$(id -u 2>/dev/null) mgr=$MGR"
[ -n "$MGR" ] || { say "EK53361_KSU_NOMGR=1"; finish; }

MGR_APPID=$(stat -c %u "/data/data/$MGR" 2>/dev/null)
[ -n "$MGR_APPID" ] || MGR_APPID=$(cmd package list packages -U "$MGR" 2>/dev/null | grep -o "uid:[0-9]*" | head -n 1 | cut -d: -f2)
[ -n "$MGR_APPID" ] || MGR_APPID=0
MGR_SHORT=$((MGR_APPID % 100000))
say "EK53361_MGR_APPID=$MGR_APPID short=$MGR_SHORT"


ENF_BEFORE=$(cat /sys/fs/selinux/enforce 2>/dev/null)
say "EK53361_KSU_ENF_BEFORE=$ENF_BEFORE"
if [ "$ENF_BEFORE" != "0" ]; then
  say "EK53361_KSU_NEEDS_PERMISSIVE=1"
  finish
fi

# KSU so 选择从严（与 Kotlin 侧 Ek53361.managerSoScore / MIN_MANAGER_SO_SCORE 同口径）：
#   必须 ELF 魔数（7f454c46）+ 分数 >= 8；分数 = kernelsu.ko +6 / late-load +5 /
#   /data/adb/ksud +2 / 名含 ksud +4、kernelsu +3、ksu +1 / >500KB +1。名字+体积最多 5 分，
#   所以 8 分必然有真实 KSU 内容证据。$D/ksud（预拷）与 $KSO 也要各自独立过门槛，
#   不因「可执行」或「路径存在」绕过；扫描只枚举管理器的 lib/arm64/*.so。
KSU_MIN_SCORE=8
ksu_elf_ok() {
  [ -f "$1" ] || return 1
  _ksu_magic=$(head -c 4 "$1" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
  [ "$_ksu_magic" = "7f454c46" ]
}
ksu_score_of() {
  # stdout: "<score> <size> <path>"；非 ELF 或分数 < KSU_MIN_SCORE 返回非 0。
  _ksu_f=$1
  ksu_elf_ok "$_ksu_f" || return 1
  _ksu_sz=$(wc -c < "$_ksu_f" 2>/dev/null); [ -n "$_ksu_sz" ] || return 1
  _ksu_s=0
  grep -qa 'kernelsu\.ko' "$_ksu_f" 2>/dev/null && _ksu_s=$((_ksu_s+6))
  grep -qa 'late-load' "$_ksu_f" 2>/dev/null && _ksu_s=$((_ksu_s+5))
  grep -qa '/data/adb/ksud' "$_ksu_f" 2>/dev/null && _ksu_s=$((_ksu_s+2))
  case "${_ksu_f##*/}" in
    *ksud*) _ksu_s=$((_ksu_s+4)) ;;
    *kernelsu*) _ksu_s=$((_ksu_s+3)) ;;
    *ksu*) _ksu_s=$((_ksu_s+1)) ;;
  esac
  [ "$_ksu_sz" -gt 500000 ] && _ksu_s=$((_ksu_s+1))
  [ "$_ksu_s" -ge "$KSU_MIN_SCORE" ] || return 1
  echo "$_ksu_s $_ksu_sz $_ksu_f"
}
BEST=""
_ksu_pre=$(ksu_score_of "$D/ksud" 2>/dev/null)
if [ -n "$_ksu_pre" ]; then
  BEST=$D/ksud
  say "EK53361_KSU_SCORE=$_ksu_pre"
fi
if [ -z "$BEST" ]; then
  _ksu_pre=$(ksu_score_of "$KSO" 2>/dev/null)
  if [ -n "$_ksu_pre" ]; then
    BEST=$KSO
    say "EK53361_KSU_SCORE=$_ksu_pre"
  fi
fi
if [ -z "$BEST" ]; then
  APK=$(pm path "$MGR" 2>/dev/null | head -n 1 | sed -e 's/^package://')
  LIBD=$(dirname "$APK")/lib/arm64
  say "EK53361_KSU_APK=$APK LIBD=$LIBD"
  : > "$D/score.txt" 2>/dev/null
  for _ksu_scan in "$LIBD"/*.so; do
    [ -f "$_ksu_scan" ] || continue
    _ksu_line=$(ksu_score_of "$_ksu_scan" 2>/dev/null) || continue
    [ -n "$_ksu_line" ] && echo "$_ksu_line"
  done | sort -rn | head -n 1 > "$D/score.txt" 2>/dev/null
  BEST=$(awk 'NF>=3 {print $3}' "$D/score.txt" 2>/dev/null)
  say "EK53361_KSU_SCORE=$(cat "$D/score.txt" 2>/dev/null)"
fi
if [ -z "$BEST" ] || [ -z "$(ksu_score_of "$BEST" 2>/dev/null)" ]; then
  say "EK53361_KSU_NOSO=1"
  finish
fi
say "EK53361_KSU_SO=$BEST size=$(wc -c < "$BEST" 2>/dev/null)"

for p in /data/adb/ksu /data/adb/ksu/bin; do
  if [ -L "$p" ] || { [ -e "$p" ] && [ ! -d "$p" ]; }; then
    mv "$p" "$p.bak" 2>/dev/null || rm -f "$p"
  fi
done
mkdir -p /data/adb /data/adb/ksu/bin
cp "$BEST" /data/adb/ksud
KSUD_RC=$?
chmod 755 /data/adb/ksud 2>/dev/null
CHMOD_RC=$?
say "EK53361_KSUD_RC=$KSUD_RC"
say "EK53361_KSUD_CHMOD_RC=$CHMOD_RC"
if [ "$KSUD_RC" -ne 0 ] || [ "$CHMOD_RC" -ne 0 ] || [ ! -x /data/adb/ksud ]; then
  say "EK53361_KSUD_EXEC_FAIL=1"
  finish
fi
rm -f /data/adb/ksu/bin/su /data/adb/ksu/bin/ksud
ln -s /data/adb/ksud /data/adb/ksu/bin/su
ln -s /data/adb/ksud /data/adb/ksu/bin/ksud
say "EK53361_KSU_LINKS=ok"
if [ -x /system/bin/su ] || [ -x /data/adb/ksu/bin/su ]; then
  say "EK53361_SU_READY=1"
else
  say "EK53361_SU_READY=0"
fi
KSUD=/data/adb/ksud

REL=$(uname -r 2>/dev/null)
PS=$(getconf PAGE_SIZE 2>/dev/null)
[ -n "$PS" ] || PS=$(getconf PAGESIZE 2>/dev/null)
[ -n "$PS" ] || PS=4096
say "EK53361_KO_REL=$REL pagesize=$PS"
KMI_MM=$(printf '%s' "$REL" | cut -d. -f1,2)
#   设备是 6.6.118-…-g554929766a0d（EK53361_KO_PATCHLEVEL=mismatch），装得上但没有保证。
#   管理器 .so 里那颗正是它开机要加载的同源产物，管理器一升级 ko 跟着变，不需要我们发版。
#   判据不变：vermagic 主.次 必须等于本机 KMI（跨 KMI 只会 Unknown symbol），抽不到即 ko_missing。
#   CAND 变成多行字符串，[ -s "$CAND" ] 直接把整串当路径判假 —— 抽取永远"失败"，
#   于是退回旧 manager.ko，正是"管理器换了、模块还是老版本"的根源。进度一律走 logf。
#   引擎成功时打 EK_KO_PATH=$D/mgr.ko；没打就退而看 $D/mgr.ko 是否已落地（双保险）。
extract_mgr_ko() {
  EXLOG=$D/extract.log
  : > "$EXLOG" 2>/dev/null
  "$ENGINE" extractko "$BEST" "$D" "$REL" "$PS" > "$EXLOG" 2>&1 &
  EPID=$!
  k=0
  while kill -0 "$EPID" 2>/dev/null && [ "$k" -lt 900 ]; do sleep 0.1; k=$((k+1)); done
  if kill -0 "$EPID" 2>/dev/null; then kill -9 "$EPID" 2>/dev/null; logf "EK53361_KO_EXTRACT_TIMEOUT ticks=$k"; fi
  wait "$EPID" 2>/dev/null
  [ -s "$EXLOG" ] && sed 's/^/[extract] /' "$EXLOG" >> "$L" 2>/dev/null
  logf "EK53361_KO_EXTRACT_TICKS=$k"
  P=$(sed -n 's/^EK_KO_PATH=//p' "$EXLOG" 2>/dev/null | head -n 1 | tr -d '\r')
  [ -n "$P" ] || P=$D/mgr.ko
  [ -s "$P" ] || P=""
  printf '%s\n' "$P"
}
KO=""
KO_SRC=""
if [ -x "$ENGINE" ] && [ -f "$BEST" ]; then
  CAND=$(extract_mgr_ko | tail -n 1)
  if [ -n "$CAND" ] && [ -s "$CAND" ]; then
    MK=$(grep -a -o 'vermagic=[0-9][0-9]*\.[0-9][0-9]*' "$CAND" 2>/dev/null | head -n 1 | cut -d= -f2)
    say "EK53361_KO_MGR=$CAND size=$(wc -c < "$CAND" 2>/dev/null) mgr_kmi=${MK:-unknown}"
    if [ -z "$MK" ] || [ "$MK" = "$KMI_MM" ]; then
      KO=$CAND
      KO_SRC=manager
    else
      say "EK53361_KO_MGR_REJECT=1 mgr_kmi=$MK want=$KMI_MM（跨 KMI 会 Unknown symbol）"
      FAIL_WHY=ko_kmi_mismatch
      finish
    fi
  else
    say "EK53361_KO_MGR=extract_failed"
  fi
else
  say "EK53361_KO_MGR=no_engine_or_so engine=$ENGINE so=${BEST:-none}"
fi

#   这里只打一行证据，用来事后判断「模块装上了、内核随后崩了」是否由跨补丁级 ko 引起；不拦链路。
if [ -n "$KO" ] && [ -s "$KO" ]; then
  KO_VM=$(grep -a -o 'vermagic=[0-9A-Za-z._-]*' "$KO" 2>/dev/null | head -n 1 | cut -d= -f2)
  KO_TOK=$(printf '%s' "$KO_VM" | sed -n 's/.*-g\([0-9a-f]\{12\}\).*/\1/p')
  REL_TOK=$(printf '%s' "$REL" | sed -n 's/.*-g\([0-9a-f]\{12\}\).*/\1/p')
  say "EK53361_KO_VERMAGIC=${KO_VM:-unknown}"
  if [ -n "$KO_TOK" ] && [ "$KO_TOK" = "$REL_TOK" ]; then
    say "EK53361_KO_PATCHLEVEL=exact token=$KO_TOK"
  else
    say "EK53361_KO_PATCHLEVEL=mismatch ko=${KO_TOK:-unknown} device=${REL_TOK:-unknown}"
  fi
fi
#   且它不做 KMI 自检。$D 每轮开跑前都被 rm -rf，不存在合法的复用场景。
if [ -n "$KO" ] && [ -f "$KO" ]; then
  say "EK53361_KO=$KO_SRC kmi=$KMI_MM path=$KO size=$(wc -c < "$KO" 2>/dev/null)"
else
  say "EK53361_KO=none src=$KO_SRC mgr=$MGR no-ko-for-kmi=$KMI_MM（管理器 so 里没有本机 KMI 的 ko）"
  FAIL_WHY=ko_missing
  finish
fi
# ---- 1.4) 上游 129-145 的 ko_patch 等价物：把 ko 的未定义符号绑成本 boot 的绝对地址 ----
#   内核 simplify_symbols() 只查 st_shndx==SHN_UNDEF 的名字，查不到就 "Unknown symbol
#   符号改成 SHN_ABS + (kallsyms 链接址 + slide)，内核就跳过导出表，只用 st_value 重定位。
#   要等 credchild 交 report 之后才写 $D/slide —— 进到这里时 slide 还没落盘，bindko 被
#   "no-slide-or-ksyms" 跳过，未绑定的 UND 符号让 finit_module 回 ENOENT（loadko rc=-1）。
#   现在等最多 6 s（chain.sh 已改成 go marker 之前落盘），仍没有就自己从引擎日志里捞。
#   原因在旧 _slide_pick：它只判 [ -s "$f" ] 就 return 0，tr 读失败（目录、无权限、内容全空白、
#   tr 自身不可执行）时输出为空但状态仍是成功 → 拿到空值、_sw 仍为 0，于是「absent 且无 WAIT」。
#   现在只接受 ^0x[0-9a-f]{6,} 的值：env（chain 侧 export，实测到不了已 fork 的子进程）> 文件 > 引擎日志，
#   空值一律继续等，并把三条通道各自的现场摊到 SLIDE_DIAG。
_slide_ok() {
  case "$1" in
    0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) return 0 ;;
  esac
  return 1
}
_slide_unread=""
_slide_pick() {
  for f in "$D/slide" "/data/local/tmp/ek53361_slide" "/data/local/tmp/cve53361_slide"; do
    if [ ! -s "$f" ]; then
      #   uid 2000、umask 077 落 0600，读的一方是 uid0 但 cap_bset 没铺满）、或内容全空白，
      #   都先记下来，别最后被压成一句 absent —— 那样事后完全无从区分是哪层坏了。
      [ -e "$f" ] && _slide_unread="${_slide_unread}${f}(empty_or_unstat:size=$(wc -c < "$f" 2>/dev/null));"
      continue
    fi
    # 不用 tr/[:space:]：设备上的 toybox tr 对 POSIX 字符类支持不一致，一旦不认就静默输出空串，
    # 正是 9.73y 那行「文件非空却读到空值」的来源。awk 取第一行第一个字段，不依赖字符类。
    _v=$(awk 'NR==1{print $1}' "$f" 2>/dev/null)
    if _slide_ok "$_v"; then printf "%s\n" "$_v"; return 0; fi
    IFS= read -r _v < "$f" 2>/dev/null || _v=""
    if _slide_ok "$_v"; then printf "%s\n" "$_v"; return 0; fi
    _slide_unread="${_slide_unread}${f}(unreadable:mode=$(ls -l "$f" 2>/dev/null | cut -c1-10));"
  done
  return 1
}
SLIDE=""
SLIDE_SRC=none
_sw=0
if _slide_ok "$EK53361_SLIDE"; then
  SLIDE=$EK53361_SLIDE; SLIDE_SRC=env
elif SLIDE=$(_slide_pick); then
  SLIDE_SRC=file
fi
while [ -z "$SLIDE" ]; do
  _c=$(grep -h -o "EK53361_SLIDE=0x[0-9a-f]*" "$D/capwrite.log" "$D/safegate.log" 2>/dev/null | tail -n 1 | sed "s/.*=//")
  if _slide_ok "$_c"; then SLIDE=$_c; SLIDE_SRC=log; break; fi
  _sw=$((_sw+1))
  [ "$_sw" -ge 24 ] && break
  sleep 0.25
  if SLIDE=$(_slide_pick); then SLIDE_SRC=file; break; fi
done
[ "$_sw" -gt 0 ] && say "EK53361_SLIDE_WAIT=$_sw"
if [ -n "$SLIDE" ]; then
  say "EK53361_SLIDE=$SLIDE src=$SLIDE_SRC"
else
  say "EK53361_SLIDE=absent"
  say "EK53361_SLIDE_DIAG env=${EK53361_SLIDE:-none} file=$(ls -l "$D/slide" 2>&1 | tr -s " ") dir=$(ls -ld "$D" 2>&1 | tr -s " ")"
  [ -n "$_slide_unread" ] && say "EK53361_SLIDE_UNREADABLE=$_slide_unread"
  #   且 CapEff 缺 CAP_DAC_OVERRIDE(0x2)；后者 openrc=0 但 hex=0。
  _sopen=$({ : < "$D/slide"; } 2>/dev/null; echo $?)
  say "EK53361_SLIDE_ID uid=$(id -u 2>&1) caps=$(grep -i '^CapEff' /proc/self/status 2>/dev/null | tr -s ' \t' ' ') enforce=$(getenforce 2>/dev/null) openrc=$_sopen hex=$(od -An -tx1 -N8 "$D/slide" 2>/dev/null | tr -s ' ')"
fi
#   4 MB~9 MB 压缩后 1 MB~2 MB）；先就地解压，再把 `*.ksyms` 全部合并成一张交给 bindko
#   （bindko 只读一个文件，且 or_insert 先到先得 → 精简表在前、全量表在后补缺）。
mkdir -p "$D/ksyms" 2>/dev/null
for g in "$D"/ksyms/*.ksg "$D"/ksyms/*.ksyms.gz; do
  [ -f "$g" ] || continue
  o=$(printf '%s' "$g" | sed -e 's/\.ksyms\.gz$//' -e 's/\.gz$//' -e 's/\.ksg$//')
  #   不以 .ksyms 收尾，下面合并的 full*.ksyms 一个都匹配不上，只剩精简表 271 名。
  case "$o" in *.ksyms) ;; *) o="$o.ksyms" ;; esac
  if [ ! -s "$o" ]; then
    gzip -dc "$g" > "$o" 2>/dev/null || busybox gzip -dc "$g" > "$o" 2>/dev/null
  fi
  if [ -s "$o" ]; then
    say "EK53361_SYMS_GZ=$(basename "$g") -> $(basename "$o") raw=$(wc -c < "$o" 2>/dev/null)"
  else
    say "! EK53361_SYMS_GZ=$(basename "$g") 解压失败（设备没有 gzip/busybox）"
  fi
done
KS=""
if ls "$D"/ksyms/*.ksyms >/dev/null 2>&1; then
  # 先写 .new 再改名：直接覆盖 merged.ksyms 时，若两份 glob 都没命中，会把上一轮的 merged
  # 截成 0 字节，后面 ls|head 又把它挑回来，于是「有表却当空表」。
  cat "$D"/ksyms/ek*.ksyms "$D"/ksyms/full*.ksyms > "$D/ksyms/merged.ksyms.new" 2>/dev/null
  if [ -s "$D/ksyms/merged.ksyms.new" ]; then
    mv -f "$D/ksyms/merged.ksyms.new" "$D/ksyms/merged.ksyms" 2>/dev/null
    KS="$D/ksyms/merged.ksyms"
  else
    rm -f "$D/ksyms/merged.ksyms.new" 2>/dev/null
    KS=$(ls "$D"/ksyms/*.ksyms 2>/dev/null | grep -v 'merged\.ksyms' | head -n 1)
  fi
  if [ -n "$KS" ]; then
    NL=$(grep -c . "$KS" 2>/dev/null)
    NF=$(ls "$D"/ksyms/*.ksyms 2>/dev/null | wc -l | tr -d ' ')
    say "EK53361_SYMS=file lines=$NL files=$NF"
    # 有全量表却只合出几百行 = glob 没吃上，明确喊出来，别让它悄悄退回精简表
    if [ -n "$(ls "$D"/ksyms/full*.ksyms 2>/dev/null)" ] && [ "$NL" -lt 1000 ]; then
      say "! EK53361_SYMS_MERGE_SHORT=1 全量表存在但合并后只有 $NL 行（glob 没匹配上）"
    fi
  fi
fi
#   而 bindko 要的只是「符号名 → 本 boot 绝对地址」。两条来源按优先级：
#     ② 运行时自己 dump /proc/kallsyms —— 需要 CAP_SYSLOG（kptr_restrict=2 时连 uid0 都会被
#        清零，那就老实报 blocked，别假装能跑）
if [ -z "$KS" ] || [ ! -s "$KS" ]; then
  KS=""
  mkdir -p "$D/ksyms" 2>/dev/null
  if [ -r /proc/kallsyms ] && ! head -n 1 /proc/kallsyms 2>/dev/null | grep -q '^0000000000000000'; then
    #   是「ADDR TYPE NAME」——原样传进去等于把地址当名字，bindko 只会绑到 0 个（sc-engine 反汇编确认）。
    #   这里就地转成引擎文法；地址是链接期地址，由 bindko 的 slide 参数搬到本 boot。
    awk 'NF>=3 {printf "%s 0x%s\n", $3, $1}' /proc/kallsyms > "$D/ksyms/runtime.ksyms" 2>/dev/null
    if [ -s "$D/ksyms/runtime.ksyms" ]; then
      KS="$D/ksyms/runtime.ksyms"
      say "EK53361_SYMS=runtime count=$(wc -l < "$KS" 2>/dev/null)"
    fi
  fi
  if [ -z "$KS" ]; then
    KR=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
    say "EK53361_SYMS=none kptr_restrict=${KR:-?} 读不到地址（缺 CAP_SYSLOG）；先在本机标定 boot.img 再跑"
  fi
fi
say "EK53361_BIND_IN slide=$SLIDE ksyms=$KS"
ELOAD=${EK_LOADER_BIN:-$D/ek-loader}
LMODE="__LOADER_MODE__"
case "$LMODE" in kopatch|lateload) ;; *) LMODE=kopatch ;; esac
say "EK53361_LOADER_MODE=$LMODE"
BOUND=0
if [ "$LMODE" = "kopatch" ] && [ -n "$SLIDE" ] && [ -n "$KS" ] && [ -f "$KS" ] && [ -f "$KO" ] && [ -x "$ELOAD" ]; then
  #   黑盒、只服务这一条链、且本机无法重建（见 payload/PROVENANCE.md）。
  ANCH_OUT=$("$ELOAD" anchor "$KS" --slide "$SLIDE" 2>&1)
  printf '%s\n' "$ANCH_OUT" | sed 's/^/[anchor] /' >> "$L" 2>/dev/null
  ANCH_N=$(printf '%s\n' "$ANCH_OUT" | sed -n 's/^ANCHOR_OK_N=//p' | tail -n 1)
  case "${ANCH_N:-0}" in
    0) say "EK53361_ANCHOR=miss slide=$SLIDE（锚点全不匹配，绑出来的地址不可信）" ;;
    *) say "EK53361_ANCHOR=ok n=$ANCH_N slide=$SLIDE" ;;
  esac
  # 模块 init 里的 setenforce(0) 默认不动（enforcing 由本脚本 3.x 自己回滚）；
  #   只有 EK_LOADER_NO_ENFORCE=1 时才 NOP 掉，与 M6 的 NOENFORCE 行为对齐。
  KL_EXTRA=""
  [ "${EK_LOADER_NO_ENFORCE:-0}" = "1" ] && KL_EXTRA="--no-enforce"
  [ "${EK_LOADER_STRIP_VERSIONS:-0}" = "1" ] && KL_EXTRA="$KL_EXTRA --strip-versions"
  KOUT=$("$ELOAD" patch "$KO" "$D/manager-bound.ko" --syms "$KS" --slide "$SLIDE" --release "$REL" $KL_EXTRA 2>&1)
  printf '%s\n' "$KOUT" | sed 's/^/[kpatch] /' >> "$L" 2>/dev/null
  KL_PATCHED=$(printf '%s\n' "$KOUT" | sed -n 's/^PATCHED=//p' | tail -n 1)
  KL_FALLBACK=$(printf '%s\n' "$KOUT" | sed -n 's/^FALLBACK=//p' | tail -n 1)
  KL_MISSING=$(printf '%s\n' "$KOUT" | sed -n 's/^MISSING=//p' | tail -n 1)
  KL_VMG=$(printf '%s\n' "$KOUT" | sed -n 's/^VERMAGIC_STATE=//p' | tail -n 1)
  say "EK53361_KPATCH patched=${KL_PATCHED:-?} fallback=${KL_FALLBACK:-?} missing=${KL_MISSING:-?} vermagic=${KL_VMG:-?}"
  case "$KOUT" in
    *"PATCH_RC=0"*)
      if [ -s "$D/manager-bound.ko" ]; then
        BOUND=2
        KO=$D/manager-bound.ko
        BMODE=ok
        say "EK53361_BIND_KO=$KO size=$(wc -c < "$KO" 2>/dev/null) mode=$BMODE"
      else
        say "EK53361_KPATCH_NOPRODUCT=1 patch 报成功但没写出产物"
      fi
      ;;
    *MISSING_SYM=*)
      # 部分成功等于失败：未绑定的 UND 让 finit_module 回 ENOENT，不如不换 ko。
      BOUND=1
      BIND_WHY=bindko_missing_syms
      say "EK53361_KPATCH_MISSING_COUNT=$(printf '%s\n' "$KOUT" | grep -c '^MISSING_SYM=' 2>/dev/null)"
      printf '%s\n' "$KOUT" | grep '^MISSING_SYM=' | head -n 12 | sed 's/^/[kpatch] /' >> "$L" 2>/dev/null
      ;;
    *) say "EK53361_KPATCH_FAILED=1 $(printf '%s' "$KOUT" | tr '\n' ' ')" ;;
  esac
else
  _bindwhy=slide_missing
  [ -n "${SLIDE}" ] && _bindwhy=ksyms_missing
  [ -x "$ELOAD" ] || _bindwhy=loader_missing
  BIND_WHY=bindko_${_bindwhy}
  say "EK53361_BIND_SKIPPED=1 why=${_bindwhy} slide=${SLIDE:-none} syms=${KS:-none}"
fi
#   且默认不开——我们靠 3.x 自己回滚 enforcing，不把模块的自我回滚能力提前拆掉。
say "EK53361_PATCHKO_OK=retired"

#   APK v2 证书写进 /data/adb/ksu/.dynamic_managers」还是「让内核自己扫 packages.list」，
#   第三条路是彻底认不了 —— 三态各自成立的条件都依赖具体管理器构建，换一家就失效。
#   现在统一交给管理器自己的 ksud：模块 live 之后跑下面 3.6 的
#   `late-load --package-name <pkg>`（内核走自己的 late-load 认领路径、由它读
#   packages.list），3.7 再补一次 best-effort `dynamic set-uid`，只为拿 Crowning 证据。
#   两条都不写 .dynamic_managers、不改 packages.list、也不 gate 链路成败。
#   先判这颗内核的模块签名策略属于哪一态，再决定要不要装、要不要先关：
#     1 allow      sig_enforce=0/N/无该参数        -> 直接 finit_module 一次
#     2 toggleable sig_enforce=1 且参数 0644 可写    -> 先 printf 0 关掉，再 finit（不撞 129）
#     3 force      sig_enforce=1 且参数 0444 只读    -> 不 finit、不 late-load，立刻停
#     4 lockdown   /sys/kernel/security/lockdown 含 [integrity]/[confidentiality]
#                  -> 即使关掉 sig_enforce 也会被 module_sig_check 拒，同样立刻停
#   失败原因写进 FAIL_WHY，由 finish() 带出，chain.sh 翻成 R7 why=...
#   EK53361_LOADKO=rc=-1 err=Key was rejected by service (os error 129) = EKEYREJECTED。
MOD_OK=0
LOAD_RC=skip
FAIL_WHY=""
KERNEL=$(uname -r 2>/dev/null)
KMI_ANDROID=$(printf '%s' "$KERNEL" | sed -n 's/.*android\([0-9][0-9]*\).*/\1/p')
KMI_VER=$(printf '%s' "$KERNEL" | cut -d. -f1,2)
if [ -n "$KMI_ANDROID" ] && [ -n "$KMI_VER" ]; then
  KSU_KMI="android$KMI_ANDROID-$KMI_VER"
else
  #   改成按 SDK 映射；两样都拿不到就明确停，不再假装能装。
  SDK=$(getprop ro.build.version.sdk 2>/dev/null)
  [ -n "$SDK" ] || SDK=$(/system/bin/getprop ro.build.version.sdk 2>/dev/null)
  case "$SDK" in
    36) KSU_KMI="android16-$KMI_VER" ;;
    35) KSU_KMI="android15-$KMI_VER" ;;
    34) KSU_KMI="android14-$KMI_VER" ;;
    33) KSU_KMI="android13-$KMI_VER" ;;
    31|32) KSU_KMI="android12-$KMI_VER" ;;
    *) KSU_KMI="" ;;
  esac
fi
if [ -z "$KSU_KMI" ]; then
  say "EK53361_KMI_UNKNOWN=1 kernel=$KERNEL sdk=${SDK:-absent}"
  FAIL_WHY=kmi_unknown
  finish
fi
say "EK53361_KSU_KMI=$KSU_KMI"
LDP="/data/local/tmp/ek53361:/data/adb/ksu/lib64:/data/adb/ksu/lib"
LL_ALLOW=""
[ "$ALLOW_SHELL" = "1" ] && LL_ALLOW=" --allow-shell"
module_live() { awk '{print $1}' /proc/modules 2>/dev/null | grep -Fqx -- "$KON"; }
SIG_PARAM=/sys/module/module/parameters/sig_enforce
SIG_ENF=$(cat "$SIG_PARAM" 2>/dev/null)
[ -n "$SIG_ENF" ] || SIG_ENF=unreadable
SIG_MODE=$(ls -l "$SIG_PARAM" 2>/dev/null | awk '{print $1}')
[ -n "$SIG_MODE" ] || SIG_MODE=absent
SIG_W=-1
case "$SIG_MODE" in
  -rw*) SIG_W=1 ;;
  -r-*) SIG_W=0 ;;
esac
MODS_DIS=$(cat /proc/sys/kernel/modules_disabled 2>/dev/null)
[ -n "$MODS_DIS" ] || MODS_DIS=unreadable
MBL=$(sed -n 's/.*module_blacklist=\([^ ][^ ]*\).*/\1/p' /proc/cmdline 2>/dev/null | head -n 1)
[ -n "$MBL" ] || MBL=none
LOCKDOWN=$(cat /sys/kernel/security/lockdown 2>/dev/null)
[ -n "$LOCKDOWN" ] || LOCKDOWN=none
LOCK_ON=0
case "$LOCKDOWN" in
  *"[integrity]"*|*"[confidentiality]"*) LOCK_ON=1 ;;
esac
SIGN_STATE=allow
case "$SIG_ENF" in
  1|[Yy]*)
    if [ "$LOCK_ON" = 1 ]; then
      SIGN_STATE=lockdown
    elif [ "$SIG_W" = 0 ]; then
      SIGN_STATE=force
    elif [ "$SIG_W" = 1 ]; then
      SIGN_STATE=toggleable
    else
      SIGN_STATE=unknown
    fi
    ;;
  0|[Nn]|unreadable) SIGN_STATE=allow ;;
  *) SIGN_STATE=unknown ;;
esac
say "EK53361_SIG_ENF=$SIG_ENF"
say "EK53361_SIG_MODE=$SIG_MODE"
say "EK53361_SIG_STATE=$SIGN_STATE"
say "EK53361_LOCKDOWN=$LOCKDOWN"
say "EK53361_MODULES_DISABLED=$MODS_DIS"
say "EK53361_MODULE_BLACKLIST=$MBL"
if module_live; then
  say "EK53361_LOADKO=skipped_already_live"
  LOAD_RC=skipped_already_live
  MOD_OK=1
else
  LOAD_PARAMS="allow_shell=$ALLOW_SHELL"
  say "EK53361_LOADKO_PARAMS=$LOAD_PARAMS"
  if [ "$SIGN_STATE" = "toggleable" ]; then
    if printf '0' > "$SIG_PARAM" 2>/dev/null; then
      SIG_ENF_OFF=$(cat "$SIG_PARAM" 2>/dev/null)
      say "EK53361_SIG_ENF_OFF=$SIG_ENF_OFF"
      if [ "$SIG_ENF_OFF" = "0" ] || [ "$SIG_ENF_OFF" = "N" ]; then
        SIGN_STATE=allow
        say "EK53361_SIG_TOGGLE=off_ok"
      else
        SIGN_STATE=force
        FAIL_WHY=sig_force_no_lkm
        say "EK53361_SIG_TOGGLE=readback_failed"
      fi
    else
      SIGN_STATE=force
      FAIL_WHY=sig_force_no_lkm
      say "EK53361_SIG_ENF_OFF=denied (FORCE 编译或参数只读)"
    fi
  fi
  #   我方 EK-53361 引擎没有 sig_enforce target（字节里没有这个字符串），这里改调随包的
  #   EK-53361-SIG（LingRoot 2.4.0 的 exp53361，只做这一步）。锚点 sig_enforce_link 来自
  #   per-build profile；profile 没这项就跳过 —— 锚错会写到别的变量上，宁可不做。
  #   清零成功后把 SIGN_STATE 降回 allow，走正常 finit_module。
  SIG_PRIM=skip
  if [ "$MOD_OK" -ne 1 ] && { [ "$SIGN_STATE" = "force" ] || [ "$SIGN_STATE" = "lockdown" ]; }; then
    SIG_ANCHOR=$(sed -n 's/^sig_enforce_link=//p' "$D/EK-53361.profile" 2>/dev/null | head -n 1)
    say "EK53361_SIG_ANCHOR=${SIG_ANCHOR:-none}"
    case "$SIG_ANCHOR" in
      0x*)
        # 与主链同一 fail-closed 标记：5.15 的 profile 尚未证实 chain2 写边界时，
        # post 不得绕过主链直接拿 SIG fork 去写 sig_enforce。
        if grep -Eq '^chain2_enabled[[:space:]]*=[[:space:]]*0[[:space:]]*$' "$D/EK-53361.profile" 2>/dev/null; then
          SIG_PRIM=blocked
          say "EK53361_SIG_PRIM=blocked_unverified_profile"
        elif [ -x "$D/EK-53361-SIG" ]; then
          SIG_PRIM=began
          say "EK53361_SIG_PRIM_BEGIN anchor=$SIG_ANCHOR"
          PRIM_OUT=$("$D/EK-53361-SIG" --profile "$D/EK-53361.profile" chain2 --attempts 200 --gate 0 --safegate 1 --target sig_enforce 2>&1)
          printf '%s\n' "$PRIM_OUT" | sed 's/^/[sigprim] /' >> "$L" 2>/dev/null
          say "EK53361_SIG_PRIM_OUT=$(printf '%s' "$PRIM_OUT" | tr '\n' ' ' | cut -c1-400)"
          SIG_AFTER=$(cat "$SIG_PARAM" 2>/dev/null)
          say "EK53361_SIG_ENF_AFTER_PRIM=${SIG_AFTER:-unreadable}"
          if [ "$SIG_AFTER" = "0" ] || [ "$SIG_AFTER" = "N" ]; then
            SIGN_STATE=allow
            SIG_PRIM=off_ok
            say "EK53361_SIG_PRIM=off_ok"
          else
            SIG_PRIM=failed
            say "EK53361_SIG_PRIM=failed"
          fi
        else
          say "EK53361_SIG_PRIM=no_engine"
        fi
        ;;
      *) say "EK53361_SIG_PRIM=no_anchor (profile 没带 sig_enforce_link，不做原语)" ;;
    esac
  fi
  if [ "$LMODE" = "lateload" ]; then
    LOAD_RC="skipped_mode_lateload"
    say "EK53361_LOADER_MODE=lateload 跳过 kopatch/finit_module，直接走管理器 ksud late-load"
  elif [ "$SIGN_STATE" = "force" ] || [ "$SIGN_STATE" = "lockdown" ]; then
    case "$SIGN_STATE" in
      force) say "EK53361_SIGN_FORCE=1" ;;
      lockdown) say "EK53361_SIGN_LOCKDOWN=1" ;;
    esac
    LOAD_RC="skip_sig_$SIGN_STATE"
    if [ "$SIG_PRIM" = "failed" ]; then
      FAIL_WHY=sig_primitive_failed
    else
      case "$SIGN_STATE" in
        force) FAIL_WHY=sig_force_no_lkm ;;
        lockdown) FAIL_WHY=lockdown_module_sig ;;
      esac
    fi
    say "EK53361_LOADKO=skipped_sig_$SIGN_STATE (前置判定：这颗内核不接受未签名 ko，不再空撞 129)"
  else
    LOAD_OUT=$("$ELOAD" load "$KO" "$LOAD_PARAMS" 2>&1)
    printf '%s\n' "$LOAD_OUT" | sed 's/^/[eload] /' >> "$L" 2>/dev/null
    LOAD_RC=$(printf '%s\n' "$LOAD_OUT" | sed -n 's/^LOAD_RC=//p' | tail -n 1)
    LOAD_STATE=$(printf '%s\n' "$LOAD_OUT" | sed -n 's/^LOAD_STATE=//p' | tail -n 1)
    _lerr=$(printf '%s\n' "$LOAD_OUT" | sed -n 's/^ERRNO=//p' | tail -n 1)
    #   下面 129/ENOENT/ENOEXEC 三条老归因分支原样复用，所以这里把旧词法补回去。
    case "$LOAD_STATE" in
      finit_ok|already_live) MOD_OK=1; LOAD_RC=0 ;;
      open_failed) MOD_OK=0; LOAD_OUT="$LOAD_OUT EK53361_LOADKO=open_fail os error $_lerr" ;;
      *) MOD_OK=0; LOAD_OUT="$LOAD_OUT os error $_lerr" ;;
    esac
    [ -n "$LOAD_RC" ] || LOAD_RC=unknown
    say "EK53361_LOADKO_OUT=$(printf '%s' "$LOAD_OUT" | tr '\n' ' ')"
    case "$LOAD_OUT" in
      *"os error 129"*|*"Key was rejected"*)
        say "EK53361_LOADKO_EKEYREJECTED=1"
        if [ "$MOD_OK" -ne 1 ]; then
          if [ "$LOCK_ON" = 1 ]; then
            FAIL_WHY=lockdown_module_sig
            say "EK53361_SIGN_LOCKDOWN=1 (sig_enforce 已放行仍被拒 => lockdown)"
          else
            FAIL_WHY=sig_rejected_by_kernel
          fi
        fi
        ;;
      #   ENOENT 只有在 ko 真不存在时才算文件问题；文件在则一定是未绑定符号（bindko 被跳过/缺表）。
      *"os error 2"*|*ENOENT*)
        if [ "$MOD_OK" -ne 1 ] && [ -z "$FAIL_WHY" ]; then
          #   脚本侧可修），finit_module 层打 "LOADKO=rc="（内核 simplify_symbols 找不到符号，即 bindko 没绑全）。
          #   只靠 [ -f "$KO" ] 猜是启发式，前缀才是判别器。
          case "$LOAD_OUT" in
            *"EK53361_LOADKO=open_fail"*)
              FAIL_WHY=ko_open_enoent; say "EK53361_LOADKO_ENOENT=1 why=open ko=$KO" ;;
            *)
              if [ -f "$KO" ]; then FAIL_WHY=unbound_symbol_enoent; say "EK53361_LOADKO_ENOENT=1 why=symbol"
              else FAIL_WHY=ko_file_missing; say "EK53361_LOADKO_ENOENT=1 why=file"; fi ;;
          esac
        fi
        ;;
      *"os error 8"*|*ENOEXEC*)
        if [ "$MOD_OK" -ne 1 ] && [ -z "$FAIL_WHY" ]; then
          FAIL_WHY=vermagic_or_crc_enoexec
          say "EK53361_LOADKO_ENOEXEC=1"
          #   所以 ENOEXEC 只有两个可能——vermagic 串不符或 CRC 不符，两者都必须换 ko 才能解。
          say "EK53361_LOADKO_ENOEXEC_WHY ko_vermagic=${KO_VM:-unknown} kernel=${REL:-unknown}"
        fi
        ;;
    esac
  fi
  #   强制签名/lockdown 下必被拒，跑它只会多烧 90 秒并刷三条失败日志。
  if [ "$MOD_OK" -ne 1 ] && [ -z "$FAIL_WHY" ] && [ -x "$KSUD" ]; then
    PKG_ARG=""
    [ -n "$MGR" ] && PKG_ARG=" --package-name $MGR"
    say "EK53361_LOADKO_LATELOAD_BEGIN kmi=$KSU_KMI pkg=$MGR"
    LL_OUT=$(LD_LIBRARY_PATH="$LDP" /system/bin/timeout 90 "$KSUD" late-load --kmi "$KSU_KMI"$PKG_ARG$LL_ALLOW 2>&1)
    printf '%s\n' "$LL_OUT" | tail -12 | sed 's/^/[ll-direct] /' >> "$L" 2>/dev/null
    say "EK53361_LOADKO_LATELOAD_DIRECT=$(printf '%s' "$LL_OUT" | tr '\n' '|' | cut -c1-320)"
    if module_live; then
      MOD_OK=1; LOAD_RC=lateload_direct; say "EK53361_LOADKO_LATELOAD=ok via=direct"
    else
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        LL_OUT2=$(/system/bin/timeout 90 "$SU" -c "export LD_LIBRARY_PATH='$LDP'; $KSUD late-load --kmi '$KSU_KMI'$PKG_ARG$LL_ALLOW; echo EK53361_LL_RC=\$?" 2>&1)
        printf '%s\n' "$LL_OUT2" | tail -12 | sed 's/^/[ll-su] /' >> "$L" 2>/dev/null
        say "EK53361_LOADKO_LATELOAD_SU=$SU $(printf '%s' "$LL_OUT2" | tr '\n' '|' | cut -c1-200)"
        if module_live; then
          MOD_OK=1; LOAD_RC=lateload_su; say "EK53361_LOADKO_LATELOAD=ok via=$SU"; break
        fi
        say "EK53361_LOADKO_LATELOAD=fail via=$SU"
      done
    fi
  fi
fi
say "EK53361_LOADKO_RC=$LOAD_RC"
ENF_AFTER_LOADKO=$(cat /sys/fs/selinux/enforce 2>/dev/null)
say "EK53361_ENF_AFTER_LOADKO=$ENF_AFTER_LOADKO"
say "EK53361_PROBE_MODULE=$(awk '{print $1}' /proc/modules 2>/dev/null | grep -Fxc -- "$KON")"
if [ -d "/sys/module/$KON/parameters" ]; then
  say "EK53361_PROBE_PARAMS=$(ls "/sys/module/$KON/parameters/" 2>&1 | tr '\n' ',')"
else
  say "EK53361_PROBE_PARAMS=absent (info: 这份 ko 没建 module params，管理器与 su 都不依赖它)"
fi
say "EK53361_PROBE_DYNFILE=$(ls -l /data/adb/ksu/.dynamic_managers 2>&1 | tr -s ' ' | head -n 1)"
say "EK53361_PROBE_KSQ=$(ls -ldZ /data/adb/ksud 2>&1 | tr -s ' ')"
say "EK53361_PROBE_SU=$(/data/adb/ksu/bin/su -c 'id -u' 2>&1 | head -n 1)"

# ---- 2.1) 9.66x：这里原本是 mgrreg 证书写盘之后的 ksud manager add 兜底 ----
#   注册改成管理器自己的 late-load 之后，这段 CLI 已经没有前置数据（REG_CS/REG_HASH 不再产生），
#   整段删除；模块是否被认由 3.6 的 late-load 与内核读 packages.list 决定。

if [ "$MOD_OK" -ne 1 ]; then
  say "EK53361_LOADKO_FAILED=1"
  say "EK53361_LOADKO_WHY=${FAIL_WHY:-${BIND_WHY:-unknown}}"
  say "EK53361_LOADKO_HINT=sig_enforce=$SIG_ENF mode=$SIG_MODE state=$SIGN_STATE lockdown=$LOCKDOWN modules_disabled=$MODS_DIS module_blacklist=$MBL：装载前置判定已确定这颗内核的模块签名策略。state=force/0444 或 lockdown 时任何未签名 ko（含管理器自己的 capsule）都会被内核拒，只能 1) 用内核私钥重签 ko（bindko/patchko 之后签，签完勿再改字节）2) 刷内置 KSU 的内核 3) 只用 uid0 不提模块。state=allow/toggleable 仍失败则按 LOADKO_OUT 的 errno 判：ENOENT=符号未绑定、ENOEXEC=vermagic/CRC 不符。"
  finish
fi
STATUS=0

SETUP_OK=0
SU_PROBE_OK=0
SU_CMD="$ENGINE relabel /data/adb/ksud; $KSUD install; echo EK53361_KS_INSTALL=\$?"
if [ "$ENF_AFTER_LOADKO" != "0" ]; then
  say "EK53361_SETUP_NEEDS_WINDOW=1"
elif [ "$ALLOW_SHELL" = "1" ]; then
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    OUT=$(/system/bin/timeout 60 "$SU" -c "$SU_CMD" 2>&1)
    printf '%s\n' "$OUT" | sed 's/^/[su-install] /' >> "$L" 2>/dev/null
    say "EK53361_SU_TRY=$SU"
    case "$OUT" in
      *"EK53361_KS_INSTALL=0"*) SETUP_OK=1; SU_PROBE_OK=1; break ;;
    esac
  done
fi
if [ "$SETUP_OK" -eq 0 ]; then
  say "EK53361_SETUP_FALLBACK=permissive"
  #   内核侧一旦不退，post.sh 就永远停在这一行（uid0 进程挂着，App 只能报超时）。包一层 180 s。
  /system/bin/timeout 180 "$ENGINE" --profile "$D/EK-53361.profile" chain2 --attempts 300 --gate 0 --safegate 1 --target selinux 2>&1 | tail -20 | sed 's/^/[fallback] /' >> "$L" 2>/dev/null
  if [ "$ENF_FB" = "0" ]; then
    if [ "$ALLOW_SHELL" = "1" ]; then
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        OUT=$(/system/bin/timeout 60 "$SU" -c "$SU_CMD" 2>&1)
        printf '%s\n' "$OUT" | sed 's/^/[su-install2] /' >> "$L" 2>/dev/null
        case "$OUT" in
          *"EK53361_KS_INSTALL=0"*) SETUP_OK=1; SU_PROBE_OK=1; say "EK53361_SU_PROBE=ok"; break ;;
        esac
      done
    fi
    if [ "$SETUP_OK" -eq 0 ]; then
      OUT=$(/system/bin/timeout 120 "$KSUD" install 2>&1)
      DRC=$?
      printf '%s\n' "$OUT" | sed 's/^/[direct-install] /' >> "$L" 2>/dev/null
      say "EK53361_KS_INSTALL_DIRECT_RC=$DRC"
      [ "$DRC" -eq 0 ] && SETUP_OK=1
    fi
    if [ "$SETUP_OK" -eq 1 ] && [ "$SU_PROBE_OK" -eq 0 ] && [ "$ALLOW_SHELL" = "1" ]; then
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        P=$(/system/bin/timeout 20 "$SU" -c 'id' 2>&1)
        case "$P" in
          *"uid=0"*) SU_PROBE_OK=1; say "EK53361_SU_PROBE=ok"; break ;;
        esac
      done
    fi
  fi
fi
say "EK53361_SETUP_OK=$SETUP_OK enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# ---- 3.6) 上游 261-290：管理器注册走它自己的 ksud late-load（模块已 live，只跑 userspace 段） ----
LATELOAD=skipped
if [ "$SETUP_OK" -eq 1 ] && [ -n "$MGR" ]; then
  say "EK53361_LATELOAD_BEGIN kmi=$KSU_KMI pkg=$MGR"
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    OUT=$(/system/bin/timeout 60 "$SU" -c "export LD_LIBRARY_PATH='$LDP'; $KSUD late-load --kmi '$KSU_KMI' --package-name '$MGR'$LL_ALLOW; echo EK53361_LATELOAD_RC=\$?" 2>&1)
    printf '%s\n' "$OUT" | tail -10 | sed 's/^/[lateload] /' >> "$L" 2>/dev/null
    case "$OUT" in
      #   所以 rc=0 只代表「命令起来了」，不含任何装载信息。这里必须再问一次 /proc/modules。
      *"EK53361_LATELOAD_RC=0"*)
        if module_live; then LATELOAD=ok; else LATELOAD=rc0_module_absent; fi
        break ;;
      *) LATELOAD=fail ;;
    esac
  done
fi
say "EK53361_LATELOAD=$LATELOAD"
#   late-load 只保证「管理器自己的 ksud 跑过 userspace 段」，它改成没改 ksu_manager_appid
#   只能在 dmesg 里看。这里不改任何状态，失败也只是证据。
mgr_probe
#   参考套件（cve53361-post.sh:399-465）是整份脚本里唯一「让内核把管理器认下来」的补刀，注释
#   明写 never gate the chain。它的四步在这里原样保留，只换掉与本机不通的器件：
#     ① uid：su 里 `cmd package list packages -U <pkg>`（3.5 已取过 MGR_APPID，优先用现成的）
#     ② packages.list 的 stat / chmod **全部走 su**。post 子进程的 cred 是 finit_module 调用者
#     ③ 触发重扫：参考用 `ksud dynamic set-uid`（SET_DYNAMIC_MANAGERS 强制 rescan）。随包 ksud
#        「exec 一次管理器 + 窗口里再列一遍包」，让内核 kretprobe 走 track_throne。
#     ④ 判据只看 dmesg 的 crowning 行，且必须按这颗 ko 的真实格式 `uid=%d` 匹配：参考套件写的
#        `<pkg>(uid=<uid>)` 在这颗 ko（与参考 hb-manager.ko 同一字节）上永远匹配不到。
#   任何出口都恢复原 mode（mgr_pl_restore 幂等，EXIT/INT/TERM/HUP trap 兜底）。失败只是证据。
# ---- 3.7) registration evidence: best-effort only, never gate the chain
DYNREG=not_applicable
DYN_EVIDENCE=none
DYN_UID=""
DYN_SETUID_RC=""
MGR_RETRY=not_needed
MGR_PLF=""
MGR_PLM=""
MGR_UID=""
MGR_SU=""
case "$MGR" in
  ''|*[!A-Za-z0-9._]*) MGR_PKGBAD=1 ;;
  *) MGR_PKGBAD=0 ;;
esac
if [ "$MGR_PKGBAD" = 1 ]; then
  DYNREG=skipped; MGR_RETRY=skipped
  say "EK53361_DYNREG_SKIP_REASON=bad_pkg pkg=${MGR:-none}"
  say "EK53361_MGR_RETRY=skipped reason=bad_pkg"
elif [ "$SETUP_OK" != "1" ]; then
  DYNREG=skipped; MGR_RETRY=skipped
  say "EK53361_DYNREG_SKIP_REASON=setup_not_ok"
  say "EK53361_MGR_RETRY=skipped reason=setup_not_ok"
elif [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "0" ]; then
  DYNREG=skipped; MGR_RETRY=skipped
  say "EK53361_DYNREG_SKIP_REASON=not_permissive_window"
  say "EK53361_MGR_RETRY=skipped reason=not_permissive_window"
else
  # ① su 通道 + uid（参考套件先找 SU_PATH，再用它取 uid）
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    [ -n "$MGR_SU" ] || MGR_SU=$SU
    _u=$(/system/bin/timeout 30 "$SU" -c "/system/bin/cmd package list packages -U $MGR" 2>/dev/null | grep -F "package:$MGR " | awk -F'uid:' 'NF>1{print $2+0}' | head -n 1)
    case "$_u" in
      ''|*[!0-9]*) : ;;
      *) [ "$_u" -gt 0 ] && MGR_UID=$_u ;;
    esac
    [ -n "$MGR_UID" ] && break
  done
  case "$MGR_APPID" in ''|*[!0-9]*) MGR_APPID=0 ;; esac
  if [ -z "$MGR_UID" ] && [ "$MGR_APPID" -gt 0 ]; then MGR_UID=$MGR_APPID; fi
  DYN_UID=$MGR_UID
  say "EK53361_DYN_UID=${MGR_UID:-none} via=${MGR_SU:-none} appid=${MGR_APPID:-0}"
  # ③ 参考套件的 rescan 触发命令：存在就跑、rc 只作证据（3.3.x 上它本身常回 E0005）
  if [ ! -x "$KSUD" ]; then
    DYNREG=skipped
    say "EK53361_DYNREG_SKIP_REASON=no_ksud"
  elif [ -z "$MGR_SU" ] || [ -z "$MGR_UID" ]; then
    DYNREG=skipped
    say "EK53361_DYNREG_SKIP_REASON=no_su_or_uid"
  else
    /system/bin/timeout 30 "$MGR_SU" -c "export LD_LIBRARY_PATH='$LDP'; $KSUD dynamic set-uid $MGR_UID" > "$D/dynsetuid.out" 2>&1
    DYN_SETUID_RC=$?
    tail -n 3 "$D/dynsetuid.out" 2>/dev/null | sed 's/^/[dynsetuid] /' >> "$L" 2>/dev/null
    if [ "$DYN_SETUID_RC" = 0 ]; then
      DYNREG=setuid_accepted; DYN_EVIDENCE=setuid_rc0
    else
      DYNREG=setuid_rc_nonzero; DYN_EVIDENCE=setuid_rc_nonzero
      if grep -qE 'Usage:|unexpected argument|unrecognized subcommand' "$D/dynsetuid.out" 2>/dev/null; then
        DYNREG=setuid_unsupported; DYN_EVIDENCE=setuid_unsupported
        say "EK53361_DYNREG_NOTE=ksud_has_no_dynamic_setuid rc=$DYN_SETUID_RC"
      fi
    fi
    say "EK53361_DYNSETUID_RC=$DYN_SETUID_RC"
  fi
  # ②④ crowning 窗口（参考套件 4.5）：只做一次，无论成败都恢复
  PLF=/data/system/packages.list
  _cnt1=0
  if [ -z "$MGR_SU" ]; then
    MGR_RETRY=skipped
    say "EK53361_MGR_RETRY=skipped reason=no_su"
  elif [ ! -f "$PLF" ]; then
    MGR_RETRY=skipped
    say "EK53361_MGR_RETRY=skipped reason=no_packages_list"
  elif [ -z "$MGR_UID" ]; then
    MGR_RETRY=skipped
    say "EK53361_MGR_RETRY=skipped reason=uid_unavailable"
  elif [ "$MGR_STATE" = "crowned" ]; then
    MGR_RETRY=not_needed
    say "EK53361_MGR_RETRY=not_needed reason=already_crowned uid=$MGR_UID"
  else
    _pm=$(/system/bin/timeout 15 "$MGR_SU" -c "stat -c %a $PLF" 2>/dev/null | awk 'NF{print $1}' | tail -n 1)
    case "$_pm" in ''|*[!0-7]*) _pm=$(stat -c '%a' "$PLF" 2>/dev/null) ;; esac
    case "$_pm" in ''|*[!0-7]*) _pm=640 ;; esac
    _ol=${_pm#"${_pm%?}"}
    case "$_ol" in
      4|5|6|7)
        MGR_RETRY=skipped
        say "EK53361_MGR_RETRY=skipped reason=mode_already_world_readable mode=$_pm"
        ;;
      *)
        # chmod 只要可能动过字节，就先登记原 mode：后面任何出口（含 trap）都按它恢复
        MGR_PLF="$PLF"; MGR_PLM="$_pm"
        /system/bin/timeout 15 "$MGR_SU" -c "chmod 0644 $PLF" >/dev/null 2>&1
        _now=$(/system/bin/timeout 15 "$MGR_SU" -c "stat -c %a $PLF" 2>/dev/null | awk 'NF{print $1}' | tail -n 1)
        case "$_now" in ''|*[!0-7]*) _now=$(stat -c '%a' "$PLF" 2>/dev/null) ;; esac
        if [ "$_now" != "644" ]; then
          MGR_RETRY=window_failed
          say "EK53361_MGR_RETRY=window_failed reason=chmod_denied mode=$_pm now=${_now:-unknown} via=$MGR_SU"
          mgr_pl_restore
        else
          MGR_RETRY=window_open
          say "EK53361_MGR_PL_WINDOW=open file=$PLF was=$_pm now=644 via=$MGR_SU uid=$MGR_UID (restore guaranteed)"
          launch_mgr >/dev/null 2>&1
          /system/bin/timeout 20 "$MGR_SU" -c "/system/bin/cmd package list packages -U $MGR" >/dev/null 2>&1
          _cnt0=$(mgr_crown_count "$MGR_UID")
          case "$_cnt0" in ''|*[!0-9]*) _cnt0=0 ;; esac
          _hit=0; _i=0
          while [ "$_i" -lt 10 ]; do
            sleep 0.5
            _i=$((_i+1))
            _cnt1=$(mgr_crown_count "$MGR_UID")
            case "$_cnt1" in ''|*[!0-9]*) _cnt1=0 ;; esac
            if [ "$_cnt1" -gt "$_cnt0" ]; then _hit=1; break; fi
          done
          say "EK53361_CROWN_HIT=$_hit round=$_i before=$_cnt0 after=$_cnt1"
          if [ "$_hit" = 1 ]; then
            MGR_RETRY=window_crowned
            DYNREG=registered; DYN_EVIDENCE=crowning_dmesg
          else
            MGR_RETRY=window_no_effect
          fi
          say "EK53361_MGR_RETRY=$MGR_RETRY what=packages_list_window"
          mgr_pl_restore
          if [ "$_hit" = 1 ]; then
            say "EK53361_DYNREG_CROWNED=1 pkg=$MGR uid=$MGR_UID"
            /system/bin/timeout 15 "$MGR_SU" -c "/system/bin/am force-stop $MGR" >/dev/null 2>&1
          fi
        fi
        ;;
    esac
  fi
fi
say "EK53361_DYNREG=$DYNREG pkg=${MGR:-none} uid=${MGR_UID:-none} setuid_rc=${DYN_SETUID_RC:-none}"
say "EK53361_MGR_RETRY_FINAL=$MGR_RETRY evidence=$DYN_EVIDENCE"

# ---- 3.7d) 复测：补救之后用最终 dmesg 重算一次（chain.sh 只认最后一条 MGR_STATE） ----
mgr_probe

#   这里显式再调一次，保持成功路径的日志顺序与 finish 之前就能看到 EK53361_ENFORCE_RESTORE。
restore_enforcing
finish
