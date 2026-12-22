#!/system/bin/sh
# KernelSU 交接脚本（payload 以 uid=0 + kernel 域执行它）。
#
# 设计要点（每一条都对应一次真机事故）：
#   1. 目标管理器包名来自 EXTRACTKIT_MGR；写死会让「选了 MilkSU 却注册成 SukiSU」。
#   2. ksud 必须来自**同一个**管理器：别的管理器的二进制拿去给本管理器注册，
#      属于跨品牌顶替，只能在没有自家 ksud 时兜底并显式告警。
#   3. ksud 只从**管理器包内**取（$APP_ROOT/*/<pkg>*/lib/arm64）。一律不从
#      /data/adb/ksu/bin/ksud 或 /data/adb/ksud 取——那是别家装过的旧件，
#      版本可能与当前管理器不符，也可能被我们自己以前写坏。
#   4. 也不再往 /data/adb 写任何东西（不覆盖 ksud、不建软链）：管理器自装的
#      那份保持原样，出问题不打我们的账。
#   5. 包内路径可能被 SELinux 挡 exec，需要可执行副本时只落到我们自己的
#      /data/local/tmp/extract-kit/bin/ksud。
#   6. EXTRACTKIT_DRYRUN=1 只做解析 + 能力探测，不动任何文件（给 App 自检用）。
#   7. EXTRACTKIT_APP_ROOT 可覆盖 /data/app，宿主机才能用假目录树测试解析。
#   8. 同一次开机里 kernelsu 已加载就不要再 late-load：包名在加载时定死。
echo "[ksu] start uid=$(id -u) selinux=$(getenforce)"
grep -E '^(Cap|Seccomp|Uid|Gid)' /proc/self/status

# 统一退出助手。注意：ksu_stage.sh 自己不再写 /sys/fs/selinux/enforce —— enforce 的恢复与复验
# 只归唯一收尾入口 ek_finalize.sh 做（先注册、后恢复、再复读确认 ==1），这里只记录当前值供诊断。
leave() {
  echo "[ksu] leave rc=$1; enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) left for ek_finalize to restore"
  exit "$1"
}


# 而本脚本正是以 uid=0 + kernel 域被 exec 的，顺手把它捞到宿主机能拉的地方。
# uid!=0（shell 自检）时整段跳过，不做任何事。
if [ "$(id -u)" = "0" ]; then
  if [ -d /sys/fs/pstore ]; then
    mkdir -p /data/local/tmp/pstore 2>/dev/null
    for _f in /sys/fs/pstore/*; do
      [ -f "$_f" ] || continue
      cp -f "$_f" "/data/local/tmp/pstore/$(basename "$_f")" 2>/dev/null
    done
    chmod -R 0666 /data/local/tmp/pstore 2>/dev/null
    echo "[pstore] harvested $(ls /data/local/tmp/pstore 2>/dev/null | wc -l) file(s)"
  else
    echo "[pstore] no /sys/fs/pstore"
  fi
fi

MGR=${EXTRACTKIT_MGR:-com.sukisu.ultra}
APP_ROOT=${EXTRACTKIT_APP_ROOT:-/data/app}
DRYRUN=${EXTRACTKIT_DRYRUN:-0}
# 所以 MapleSu/XEC 显示未安装。REGISTER_ONLY=1 表示"不要再 insmod，只把 appid 改成本管理器"。
REGISTER_ONLY=${EXTRACTKIT_REGISTER_ONLY:-0}
MGR_UID_ENV=${EXTRACTKIT_MGR_UID:-}
PROBE_ONLY=${EXTRACTKIT_PROBE_ONLY:-0}
# 以前这里 14 处写死了模块名，别家构建把模块叫 ksu / kernelsu_lkm 时
# 卸载、判活、阶梯成功判定全部失灵，看起来像"装不上"。
KON=${EXTRACTKIT_KO_NAME:-kernelsu}
case "$KON" in *.ko) KON=${KON%.ko} ;; esac
[ -n "$KON" ] || KON=kernelsu
echo "[ksu] mgr=$MGR app_root=$APP_ROOT dryrun=$DRYRUN register_only=$REGISTER_ONLY probe_only=$PROBE_ONLY mgr_uid=${MGR_UID_ENV:-?} ko=$KON"

# ---- 注册强证据解析（唯一允许判定“已注册”的地方） ---------------------------------
# 1) appid_confirmed <输出>：ksud 自己打印的 "set manager appid" 行，取箭头右侧（无箭头取冒号后），
#    必须严格等于 $MGR 或数字 uid $MGR_UID_ENV；命中时输出该 appid 并返回 0。
#    只认等值，不认子串/最后字段/rc=0/模块存在/upstream loaded 字样。
# 2) kernel_appid_confirmed：回读内核模块参数 package_name / manager_package_name /
#    manager_appid，严格等于 $MGR 或 $MGR_UID_ENV 时输出该值并返回 0。
#    内核模块已把当前包名/uid 绑定到所选目标时，register-only 无需再 late-load；
#    若已经明确打印了另一个 appid，则绝不拿内核旧值掩盖冲突。
appid_confirmed() {
  _ac_line=$(printf '%s\n' "$1" | tr -d '\r' | grep -i 'set manager appid' | tail -n 1)
  [ -n "$_ac_line" ] || return 1
  _ac=$(printf '%s\n' "$_ac_line" | sed 's/.*-> *//; s/^[^:=]*set manager appid[^:=]*[:=]* *//; s/[[:space:]]*$//')
  [ -n "$_ac" ] || return 1
  if [ "$_ac" = "$MGR" ]; then printf '%s\n' "$_ac"; return 0; fi
  if [ -n "$MGR_UID_ENV" ] && [ "$_ac" = "$MGR_UID_ENV" ]; then printf '%s\n' "$_ac"; return 0; fi
  return 1
}
kernel_appid_confirmed() {
  for _kp in "/sys/module/$KON/parameters/package_name" "/sys/module/$KON/parameters/manager_package_name" "/sys/module/$KON/parameters/manager_appid" /sys/module/kernelsu/parameters/package_name /sys/module/kernelsu/parameters/manager_package_name /sys/module/kernelsu/parameters/manager_appid; do
    [ -r "$_kp" ] || continue
    _kv=$(cat "$_kp" 2>/dev/null | tr -d ' \t\r\n')
    [ -n "$_kv" ] || continue
    if [ "$_kv" = "$MGR" ]; then printf '%s\n' "$_kv"; return 0; fi
    if [ -n "$MGR_UID_ENV" ] && [ "$_kv" = "$MGR_UID_ENV" ]; then printf '%s\n' "$_kv"; return 0; fi
  done
  return 1
}

# 能不能读 APP_ROOT：shell 域读不了 /data/app，只有 root 能，必须报出来，
# 否则 App 自检会把"没权限"误显示成"缺 ksud"。
ROOT_OK=0
if ls "$APP_ROOT" >/dev/null 2>&1; then
  ROOT_OK=1
fi
echo "[resolve] app_root=$APP_ROOT readable=$ROOT_OK"

PROBE_DIR=/data/local/tmp/extract-kit

# 从 UserService 直接拉起来是 uid=2000 —— 日志里必须一眼看出来。
PPG_STATE=""
[ -n "${PPG_ROOT_CMD:-}" ] && PPG_STATE="set"
echo "[ksu] invoked-as uid=$(id -u) argv0=$0 ppg=$PPG_STATE"
# uid=0 时给 App 留两份证据（App 自己是 shell 域，读不了 /sys/module/*/parameters）：
#   root_uid    —— 证明"确实以 uid=0 跑过一次"
#   ksu_params  —— 内核参数回读（唯一不靠我们自证的 appid 判据）
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$PROBE_DIR" 2>/dev/null
  echo 0 > "$PROBE_DIR/root_uid" 2>/dev/null && chmod 0666 "$PROBE_DIR/root_uid" 2>/dev/null
  {
    for _p in /sys/module/kernelsu/parameters/* /sys/module/ksu/parameters/*; do
      [ -f "$_p" ] && echo "$(basename "$_p")=$(cat "$_p" 2>&1)"
    done
  } > "$PROBE_DIR/ksu_params" 2>/dev/null
  chmod 0666 "$PROBE_DIR/ksu_params" 2>/dev/null
  echo "[ksu] root-only dump: root_uid=$(cat "$PROBE_DIR/root_uid" 2>/dev/null) params=$(wc -l < "$PROBE_DIR/ksu_params" 2>/dev/null) line(s)"
fi

# 可执行候选：ELF 真二进制，或带 shebang 的脚本（全零坏文件两者都不满足）
is_bin() {
  head -c 4 "$1" 2>/dev/null | grep -qa ELF && return 0
  head -c 2 "$1" 2>/dev/null | grep -qa "#!" && return 0
  return 1
}
# 探测超时：随机 .so 里有会卡住的，别让一次 --version 把整个交接挂死
TO=""
command -v timeout >/dev/null 2>&1 && TO=timeout
run_to() { if [ -n "$TO" ]; then timeout 5 "$@"; else "$@"; fi; }
#       半分钟；用户要求整条收尾 10 s 内可见结果，这里按 4 s 截断。
RUNTO=""
command -v timeout >/dev/null 2>&1 && RUNTO="timeout 4"

# 里没有 ksud 这个词，只认 ksud 会把唯一候选拒掉（用户 m09750 的无效就是这里）。
# ksud/kernelsu 两个字都不出现（用户 m14641「latest late load 没效果」就是这里：
# 候选被 ksud_like 拒掉 → 跨包借了 Sukisu 的 ksud 去给 com.xecpro.kernel 注册）。
# 所以品牌词之外再认「(uapi: N)」，并且必须用 late-load --help 确认真是 ksud 构建，
# 否则任何顺手打了 uapi 的库都会被当成 ksud。
ksud_like() {
  _v=$(run_to "$1" --version 2>&1 | head -1)
  echo "$_v" | grep -qiE 'ksud|kernelsu' && return 0
  echo "$_v" | grep -qiE 'uapi:' || return 1
  # --kmi/--allow-shell/--package-name；这些同样证明它是 ksud 的 late-load 子命令。
  run_to "$1" late-load --help 2>&1 | grep -qiE 'kernelsu\.ko|package-name|package-uid|allow-shell|--kmi' || return 1
  return 0
}
ver_of() { run_to "$1" --version 2>&1 | head -1; }

# ---- 9.313：资产探针。一次真机就把「这家管理器到底带不带 kernelsu.ko、CLI 认哪套
# ---- late-load 参数」问清楚，不再靠猜。全部只读，不加载任何东西。
probe_assets() {
  echo "---- probe: manager package assets ----"
  _hit=0
  for _d in "$APP_ROOT"/*/"$MGR"*/; do
    [ -d "$_d" ] || continue
    _hit=1
    echo "[probe] dir=$_d"
    ls -l "$_d/lib/arm64" 2>&1 | sed "s/^/[probe] lib: /"
    ls -l "$_d/lib/arm64-v8a" 2>&1 | sed "s/^/[probe] lib: /"
    ls -l "$_d" 2>&1 | sed "s/^/[probe] pkg: /"
  done
  [ "$_hit" = 0 ] && echo "[probe] no directory matched $APP_ROOT/*/$MGR*/"
  echo "---- probe: kernelsu.ko anywhere in the package ----"
  for _d in "$APP_ROOT"/*/"$MGR"*/; do
    [ -d "$_d" ] || continue
    find "$_d" -maxdepth 3 -name "*.ko" 2>/dev/null | while read -r _k; do
      echo "[probe] ko=$(stat -c %s "$_k" 2>/dev/null)B $_k"
    done
  done
  echo "---- probe: on-device leftovers ----"
  echo "[probe] pstore=$(ls /sys/fs/pstore 2>/dev/null | wc -l) kernelsu_in_proc_modules=$(grep -c "^$KON " /proc/modules 2>/dev/null)"
  echo "---- probe: cli help ----"
  if [ -n "$SRC" ]; then
    echo "[probe] cli=$SRC"
    run_to "$SRC" --version 2>&1 | head -3 | sed "s/^/[probe] ver: /"
    run_to "$SRC" --help 2>&1 | head -40 | sed "s/^/[probe] help: /"
    run_to "$SRC" late-load --help 2>&1 | head -40 | sed "s/^/[probe] late-load help: /"
  else
    echo "[probe] no cli resolved yet (SRC empty)"
  fi
  echo "---- probe: end ----"
}
SRC=""
SRC_OWNER=""
SRC_WHY=""

# 真机上 late-load 是以 u:r:kernel:s0（root）跑的，直接 exec /data/app 里的私有 .so
# 会被 SELinux 挡（或崩在更早的初始化），表现就是「自家 ksud 探测失败 → 跨包借别人的」。
# probe_ok 通过时把副本留在 $PICK，调用方优先用它。
PICK=""
probe_ok() {
  _f=$1
  _who=$2
  if ksud_like "$_f"; then
    echo "[probe] $_who inplace=ok"
    PICK=""
    return 0
  fi
  _t=$PROBE_DIR/probe.$$
  mkdir -p "$PROBE_DIR" 2>/dev/null
  if ! cp "$_f" "$_t" 2>/dev/null; then
    echo "[probe] $_who inplace=reject copy=fail"
    return 1
  fi
  chmod 755 "$_t" 2>/dev/null
  if ksud_like "$_t"; then
    mv -f "$_t" "$PROBE_DIR/ksud.pick" 2>/dev/null && PICK="$PROBE_DIR/ksud.pick"
    echo "[probe] $_who inplace=reject copy=ok"
    return 0
  fi
  rm -f "$_t" 2>/dev/null
  echo "[probe] $_who inplace=reject copy=reject"
  return 1
}

# 静态挑自家 ksud：必须同时具备 late-load 与 package-name 两串，再用
# uapi: / "KernelSU version" / "kernelsu.ko" 打分取最高（同分取体积大的）。
# 理由：真机上这段跑在 u:r:kernel:s0，exec /data/app 里的 .so 会崩，只能靠静态特征定案；
# 但同目录下 libghostlock.so 这类也会带 late-load+kernelsu，不打分就会拿错二进制当 ksud。
static_pick() {
  _best=""; _bs=-1; _bz=0
  for _f in "$1"/*.so; do
    [ -f "$_f" ] || continue
    is_bin "$_f" || continue
    # package-name 串（它们只认裸 late-load 或别家 flag），以前会因为
    # 这一条把唯一正确的自家 ksud 判掉，然后整条交接 FATAL。
    grep -qa 'late-load' "$_f" 2>/dev/null || continue
    _s=0
    grep -qa 'uapi:' "$_f" 2>/dev/null && _s=$((_s+3))
    grep -qa 'KernelSU version' "$_f" 2>/dev/null && _s=$((_s+3))
    grep -qa 'kernelsu\.ko' "$_f" 2>/dev/null && _s=$((_s+2))
    grep -qa 'already loaded, skip loading ko' "$_f" 2>/dev/null && _s=$((_s+2))
    grep -qa 'package-name' "$_f" 2>/dev/null && _s=$((_s+2))
    grep -qa -- '--allow-shell' "$_f" 2>/dev/null && _s=$((_s+1))
    _z=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
    [ -z "$_z" ] && _z=0
    # 并且落盘给注册阶段排序用：名字里没有 ksud 的 CLI（libxeccli.so）也能被选中。
    _cpn=0
    grep -qa -- '--package-name' "$_f" 2>/dev/null && _cpn=1
    echo "[resolve] cand $(basename "$_f") score=$_s size=$_z caps=pn$_cpn" >&2
    mkdir -p "$PROBE_DIR" 2>/dev/null
    printf '%s %s %s\n' "$_s" "$_z" "$_f" >> "$PROBE_DIR/candidates.all" 2>/dev/null
    if [ "$_s" -gt "$_bs" ] || { [ "$_s" -eq "$_bs" ] && [ "$_z" -gt "$_bz" ]; }; then
      _best=$_f; _bs=$_s; _bz=$_z
    fi
  done
  [ -n "$_best" ] && { echo "$_best"; return 0; }
  return 1
}

# 打分：kernelsu 名 +5、ksu 名 +3、*.ko +3、体积大者优先同分。
# 结果写进 KO_PICK / KO_SCORE，供 late-load 阶梯失败后的 insmod 兜底使用，
# 不再去 /data/adb/ksu/lib 捡别家装的模块（那会把内核注册成别人的包名）。
KO_PICK=""
KO_SCORE=0
static_pick_ko() {
  _kbest=""; _kbs=0; _kbz=0
  for _f in "$1"/*.ko; do
    [ -f "$_f" ] || continue
    _s=3
    case "$(basename "$_f")" in
      *kernelsu*) _s=$((_s+5)) ;;
      *ksu*)      _s=$((_s+3)) ;;
    esac
    _z=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
    [ -z "$_z" ] && _z=0
    echo "[resolve] ko cand $(basename "$_f") score=$_s size=$_z" >&2
    if [ "$_s" -gt "$_kbs" ] || { [ "$_s" -eq "$_kbs" ] && [ "$_z" -gt "$_kbz" ]; }; then
      _kbest=$_f; _kbs=$_s; _kbz=$_z
    fi
  done
  [ -n "$_kbest" ] || return 1
  KO_PICK=$_kbest
  KO_SCORE=$_kbs
  echo "[resolve] ko pick $(basename "$_kbest") score=$_kbs size=$_kbz"
  return 0
}

# 扫描一个 lib 目录，命中就填 SRC / SRC_OWNER / SRC_WHY（why=self|cross|self_static）
scan_dir() {
  [ -n "$SRC" ] && return 0
  d=$1
  [ -d "$d" ] || return 0
  # 理由：真机上这一段是以 u:r:kernel:s0 跑的，同一个 .so 在这里 exec 会崩（SIGILL/segv），
  # 于是"自家没找到"→跨包借了别人的 ksud，管理器就永远注册成别家的包名。
  if [ "$3" = self ]; then
    static_pick_ko "$d" >/dev/null || true
    if _p=$(static_pick "$d"); then
      SRC=$_p
      SRC_OWNER=$2
      SRC_WHY=self_static
      echo "[resolve] static pick $(basename "$_p") (best score, skip exec probe)"
      return 0
    fi
  fi
  # 两轮：先只看文件名像 ksud 的（librczajmyvun.so 这种看不出来，就落到第二轮），
  # 避免对每个随机 .so 都跑一次 --version（有的会 SIGILL，日志很脏）。
  for pass in 1 2; do
    for f in "$d"/*.so; do
      [ -f "$f" ] || continue
      case "$f" in
        *ksud*) [ "$pass" = 1 ] || continue ;;
        *)      [ "$pass" = 2 ] || continue ;;
      esac
      chmod 755 "$f" 2>/dev/null
      is_bin "$f" || continue
      probe_ok "$f" "$(basename "$f")" || continue
      SRC=${PICK:-$f}
      SRC_OWNER=$2
      SRC_WHY=$3
      return 0
    done
  done
  # rs 版 ksud 在某些内核上 exec 会立刻崩（SIGILL/segv），可它就是唯一正确的来源。
  if [ "$3" = self ]; then
    if _p=$(static_pick "$d"); then
      SRC=$_p
      SRC_OWNER=$2
      SRC_WHY=self_static
      echo "[resolve] static pick $(basename "$_p") (exec probe failed, accept by score)"
      return 0
    fi
  fi
}

# 1) 先只在目标管理器自己的 lib 里找（这才是正确来源）
# （甚至上一个管理器包）的候选会留在里面，注册阶段按分数取前 6 就可能拿到
# 别家的 CLI 去给自己注册。每轮扫描前必须清空，保证候选只来自本次扫描。
rm -f "$PROBE_DIR/candidates.all" 2>/dev/null
SCAN_N=0
# 扫过一遍，并把确切 CLI 路径写进 /data/local/tmp/ksu.cli。本机内核在 execve
# 时把 ambient 集合清掉（9.316 真机：CapPrm/CapEff/CapAmb 全 0，只剩 CapInh），
# 所以这个 shell 起来之后 ls /data/app 必然失败，再靠扫描就是死路。
# payload 是按分数排好序写的（app= / ko= / cli=），这里既取 CLI 也取 KO，
# 任何指向 /data/adb 或别的包的行都被丢弃 —— late load 只可能来自这个包。
CLI_HINT=""
HINT_REJ=0
HINT_FILE=${EXTRACTKIT_HINT_FILE:-/data/local/tmp/ksu.cli}
HINT_DIR=$(sed -n 's/^app=//p' "$HINT_FILE" 2>/dev/null | head -n1)
for _h in ${EXTRACTKIT_KSUD_PATH:-} $(sed -n 's/^cli=//p' "$HINT_FILE" 2>/dev/null); do
  [ -n "$_h" ] || continue
  case "$_h" in
    */"$MGR"*) : ;;
    *) HINT_REJ=$((HINT_REJ + 1)); echo "[resolve] hint rejected (outside package): $_h"; continue ;;
  esac
  [ -f "$_h" ] || continue
  if [ -z "$CLI_HINT" ]; then CLI_HINT=$_h; fi
done
for _k in $(sed -n 's/^ko=//p' "$HINT_FILE" 2>/dev/null); do
  [ -n "$_k" ] || continue
  case "$_k" in
    */"$MGR"*) : ;;
    *) HINT_REJ=$((HINT_REJ + 1)); echo "[resolve] ko hint rejected (outside package): $_k"; continue ;;
  esac
  [ -f "$_k" ] || continue
  [ -z "$KO_PICK" ] && { KO_PICK=$_k; KO_SCORE=hint; }
done
echo "[resolve] hint file=$HINT_FILE cli hint=${CLI_HINT:-none} ko hint=${KO_PICK:-none} rejected=$HINT_REJ"
if [ -n "$CLI_HINT" ]; then
  SRC=$CLI_HINT
  SRC_OWNER=$(stat -c %u "$CLI_HINT" 2>/dev/null)
  SRC_WHY=self
  echo "[resolve] cli from hint: $SRC (skip the $APP_ROOT scan)"
elif [ -n "$HINT_DIR" ] && [ -d "$HINT_DIR" ]; then
  SCAN_N=$((SCAN_N + 1))
  echo "[resolve] scan dir (hint app): $HINT_DIR"
  scan_dir "$HINT_DIR/lib/arm64" "$MGR" self
  scan_dir "$HINT_DIR/lib/arm64-v8a" "$MGR" self
  scan_dir "$HINT_DIR" "$MGR" self
else
  for d in $(ls -d $APP_ROOT/*/"$MGR"*/lib/arm64 2>/dev/null); do
    SCAN_N=$((SCAN_N + 1))
    echo "[resolve] scan dir: $d"
    scan_dir "$d" "$MGR" self
  done
fi
echo "[resolve] scanned $SCAN_N dir(s) for $MGR (cross=0)"

# 2) 9.204 起不再跨包借用：只在选定的这一个管理器包里找，找不到就直接失败。
#    理由：别家的 ksud 会把内核模块注册成别家的包名，管理器永远看不到 root；
#    宁可失败并明确报错，也不拿别人的二进制去顶。

# 3) 到此为止：ksud 只认选定管理器包内（self / self_static）。
#    /data/local/tmp/ksud、/data/adb/ksud、/data/adb/ksu/bin/ksud 一律不做来源 ——
#    那几个位置可能是别家装的旧版本，可能是我们自己以前写坏的，也可能是
#    本管理器不认的二进制，拿它注册等于白提权。

if [ -z "$SRC" ]; then
  if [ "$ROOT_OK" = 0 ]; then
    echo "[resolve] mgr=$MGR src= owner= cross=0 why=noperm"
    echo "[ksu] not root (uid=$(id -u)): cannot read $APP_ROOT, so the manager ksud cannot be located"
    echo "[ksu] exit=3 (needs the payload su channel; caller must retry through it)"
    leave 3
  fi
  echo "[resolve] mgr=$MGR src= owner= cross=0 why=none"
  # 这类库，它只读内核状态。这种管理器不可能靠“包内 ksud”被注册，必须说人话。
  echo "[ksu] MGR_NO_CLI: $MGR shipped no late-load-capable binary (scanned $SCAN_N dir(s) under $APP_ROOT/*/$MGR*/lib/arm64; cross=0; 9.204 policy: no cross-package borrow, no /data/adb)"
  # 不再回退到 /data/local/tmp/ksud —— 那不是这个包的二进制。
  if [ -n "$KO_PICK" ]; then
    echo "[ksu] package ships a module: ko=$KO_PICK score=$KO_SCORE (no CLI, insmod only)"
    echo "[ksu] note: a bare module loads kernelsu but cannot register $MGR's appid"
    SRC=""
    SRC_OWNER=$MGR
    SRC_WHY=ko_only
    KO_ONLY=1
  else
    echo "[ksu] exit=5 (no in-package late-load CLI and no in-package ko; nothing else may be borrowed)"
    leave 5
  fi
fi

# 不需要 exec 任何东西），不再拼 late-load 阶梯。
if [ "${KO_ONLY:-0}" = 1 ]; then
  CROSS=0
  echo "[resolve] mgr=$MGR src= owner=$SRC_OWNER cross=$CROSS why=$SRC_WHY"
  if [ "$DRYRUN" != 0 ]; then
    echo "[ksu] dryrun: would insmod $KO_PICK (package-local module, score=$KO_SCORE)"
    echo "[resolve] dryrun=1, nothing written (policy: package-local only, no /data/adb)"
    leave 0
  fi
  echo "[ksu] insmod $KO_PICK (package-local module, score=$KO_SCORE)"
  insmod "$KO_PICK" 2>&1 | tail -n 3
  _i=0
  while [ $_i -lt 20 ]; do
    grep -q "^$KON " /proc/modules && break
    _i=$((_i + 1))
    sleep 0.1
  done
  if grep -q "^$KON " /proc/modules; then
    echo KSU_LOADED
    leave 0
  fi
  echo KSU_MISSING
  echo "[ksu] exit=5 (in-package module did not load; nothing outside $MGR is a source)"
  leave 5
fi

CROSS=0
echo "[resolve] mgr=$MGR src=$SRC owner=$SRC_OWNER cross=$CROSS why=$SRC_WHY"
echo "[ksu] source version: $(ver_of "$SRC")"

# 4) 9.320：逐 flag 探测能力。上游 cli.rs 的 LateLoad 只有
#    {magica, allow_shell, post_magica, kmi, package_name} 五个参数，
#    这里只探真正会用到的三个（kmi / allow_shell / package_name）；
#    下面两条阶梯都只拿支持的那几个去拼组合。
CAP_KMI=0; CAP_AS=0; CAP_PN=0
FLAG_OK=0
HELP=""
if [ "$SRC_WHY" = self_static ]; then
  # exec 探测已失败（SIGILL/被 SELinux 挡），拿不到 help。能做的是直接在
  # 二进制里找那些 flag 字符串，比“假设全部支持”准得多。
  HELP="(static)"
  grep -qa -- '--kmi' "$SRC" 2>/dev/null && CAP_KMI=1
  grep -qa -- '--allow-shell' "$SRC" 2>/dev/null && CAP_AS=1
  grep -qa -- '--package-name' "$SRC" 2>/dev/null && CAP_PN=1
  echo "[ksu] static source: flags from binary kmi=$CAP_KMI allow-shell=$CAP_AS package-name=$CAP_PN"
  if [ $((CAP_KMI + CAP_AS + CAP_PN)) -eq 0 ]; then
    CAP_KMI=1; CAP_AS=1; CAP_PN=1
    echo "[ksu] static source: no flag strings found, assume kmi+allow-shell+package-name"
  fi
else
  HELP=$("$SRC" late-load --help 2>&1)
  [ -z "$HELP" ] && HELP=$("$SRC" --help 2>&1)
  echo "$HELP" | grep -q -- '--kmi' && CAP_KMI=1
  echo "$HELP" | grep -q -- '--allow-shell' && CAP_AS=1
  echo "$HELP" | grep -q -- '--package-name' && CAP_PN=1
  # 直接到二进制里补判，避免把 package-name 丢掉导致注册阶梯退化。
  if [ "$CAP_PN" = 0 ] && grep -qa -- '--package-name' "$SRC" 2>/dev/null; then
    CAP_PN=1
    echo "[cap] package-name via static string (help did not list it)"
  fi
  echo "[ksu] help: $(echo "$HELP" | grep -i -m4 -E 'kmi|package|allow-shell' | tr '
' '|')"
  echo "[ksu] caps kmi=$CAP_KMI allow-shell=$CAP_AS package-name=$CAP_PN"
  if [ $((CAP_KMI + CAP_AS + CAP_PN)) -eq 0 ]; then
    echo "[ksu] warn: --help listed no known late-load flag; ladder will start from bare late-load"
  fi
fi
[ "$CAP_PN" = 1 ] && FLAG_OK=1

# 5) 自检模式：到此为止，不碰 /data/adb
if [ "$DRYRUN" != 0 ]; then
  echo "[resolve] dryrun=1, nothing written (policy: package-local only, no /data/adb)"
  leave 0
fi

# 6) 直接从包内那份跑；/data/app 可能被 SELinux 挡 exec，就在我们自己的目录里
#    放一份可执行副本（绝不写 /data/adb）。
KSUD="$SRC"
BIN_DIR=/data/local/tmp/extract-kit/bin
if mkdir -p "$BIN_DIR" 2>/dev/null && cp "$SRC" "$BIN_DIR/ksud.new" 2>/dev/null && \
   chmod 755 "$BIN_DIR/ksud.new" 2>/dev/null && mv -f "$BIN_DIR/ksud.new" "$BIN_DIR/ksud" 2>/dev/null; then
  if is_bin "$BIN_DIR/ksud" && { [ "$SRC_WHY" = self_static ] || ksud_like "$BIN_DIR/ksud"; }; then
    KSUD="$BIN_DIR/ksud"
    echo "[ksu] copied package ksud -> $KSUD (src=$SRC)"
  else
    rm -f "$BIN_DIR/ksud" 2>/dev/null
    echo "[ksu] copy self-check failed; using in-package $SRC"
  fi
else
  rm -f "$BIN_DIR/ksud.new" 2>/dev/null
  echo "[ksu] copy to $BIN_DIR failed; using in-package $SRC"
fi
if ! is_bin "$KSUD" || { [ "$SRC_WHY" != self_static ] && ! ksud_like "$KSUD"; }; then
  echo "[ksu] $KSUD self-check failed; fall back to in-package $SRC"
  KSUD="$SRC"
fi
echo "[ksu] ksud=$KSUD ver=$(ver_of "$KSUD")"

# 6b) 9.291：CLI 自检 —— 证明这个二进制真的会说 late-load（XEC 的 xudc 打 "xudc <ver> (uapi: 6)"）。
CLI_OK=0
CLI_VER=$("$KSUD" --version 2>&1 | head -n 2 | tr '\n' ' ' | tr -s ' ')
CLI_HELP=$("$KSUD" late-load --help 2>&1 | head -n 3 | tr '\n' ' ' | tr -s ' ')
echo "[resolve] cli: ${CLI_VER:-(empty)}"
echo "[resolve] cli help: ${CLI_HELP:-(empty)}"
case "$CLI_VER $CLI_HELP" in
  *uapi:*|*KernelSU*|*late-load*|*Usage*|*package-name*) CLI_OK=1 ;;
esac
echo "[resolve] cli_ok=$CLI_OK"

# 只读探针，任何模式都跑，probe_only 也跑。
probe_assets

if [ "$PROBE_ONLY" = 1 ]; then
  echo "[ksu] probe-only: mgr=$MGR src=$SRC owner=$SRC_OWNER cli=$KSUD cli_ok=$CLI_OK caps=pn$CAP_PN,as$CAP_AS,kmi$CAP_KMI"
  echo "[ksu] probe-only: nothing registered; /data/adb untouched"
  leave 0
fi

# 7) KMI 按真实内核推断（可用 EXTRACTKIT_KMI 覆盖）
KV=$(uname -r)
KMI=android15-6.6
case "$KV" in
  5.10.*) KMI=android12-5.10 ;;
  5.15.*) KMI=android13-5.15 ;;
  6.1.*) KMI=android14-6.1 ;;
  6.6.*) KMI=android15-6.6 ;;
  6.12.*) KMI=android16-6.12 ;;
  6.17.*|6.18.*) KMI=android17-6.18 ;;
esac
if [ -n "${EXTRACTKIT_KMI:-}" ]; then
  echo "[ksu] kmi override: $KMI -> $EXTRACTKIT_KMI"
  KMI="$EXTRACTKIT_KMI"
fi

# ksud 只在 load_module 那一次把 appid 交给内核。上游（tiann/KernelSU userspace/ksud/src/unload.rs
# 与 cli.rs 的 LateLoad）给的办法就是：先 unload，再让自家 ksud 以 --package-name 重新加载。
# 另外 /data/adb/ksu 与 /data/adb/ksu/bin 必须是真目录（不是符号链接/普通文件）并且带
# u:object_r:ksu_file:s0，否则 `ksud install` 会以 "not a regular directory" 失败，
# 按 APK 签名认管理员的构建就永远不会登记这个管理器。
ksu_relabel() {
  _p=$1
  [ -e "$_p" ] || return 0
  if command -v chcon >/dev/null 2>&1; then
    chcon u:object_r:ksu_file:s0 "$_p" 2>/dev/null && return 0
  fi
  return 1
}
repair_adb_tree() {
  echo "[ksu] repair: /data/adb/ksu state"
  for _d in /data/adb/ksu/bin /data/adb/ksu /data/adb/modules; do
    if [ -L "$_d" ]; then echo "[ksu] repair: removing symlink $_d"; rm -f "$_d" 2>/dev/null; fi
    if [ -e "$_d" ] && [ ! -d "$_d" ]; then echo "[ksu] repair: removing non-directory $_d"; rm -f "$_d" 2>/dev/null; fi
  done
  mkdir -p /data/adb/ksu/bin /data/adb/modules 2>/dev/null
  chmod 700 /data/adb/ksu /data/adb/ksu/bin 2>/dev/null
  ls -ld /data/adb/ksu /data/adb/ksu/bin 2>&1 | sed 's/^/[ksu] repair: /'
}
ksu_unload() {
  _bin=$1
  grep -q "^$KON " /proc/modules || { echo "[ksu] unload: module not loaded, skip"; return 0; }
  if ! grep -qa 'unload' "$_bin" 2>/dev/null; then
    echo "[ksu] unload: $(basename "$_bin") has no unload subcommand"
    return 1
  fi
  echo "[ksu] unload: $(basename "$_bin") unload"
  _o=$("$_bin" unload 2>&1); _r=$?
  printf '%s\n' "$_o" | head -n 12 | sed 's/^/[ksu] unload: /'
  echo "[ksu] unload: rc=$_r module_now=$(grep -c "^$KON " /proc/modules)"
  return $_r
}

# 8b) 9.289：只改管理器 appid，不再 insmod。
#     前提：payload 已经 load 了 kernelsu.ko，模块在位但 appid 指向它自己认的包名。
#     判据：管理器自己的 ksud 输出严格的 "set manager appid" 等值行（包名或 uid）；rc=0 不算。
#     成功后写 mgr_registered 并输出 EK_STAGE_REGISTERED 强证据行；enforce 留给 ek_finalize.sh。
if [ "$REGISTER_ONLY" = "1" ]; then
  echo "[ksu] register-only: kernelsu already in /proc/modules (count=$(grep -c "^$KON " /proc/modules))"
  echo "[ksu] register-only: target manager $MGR uid=${MGR_UID_ENV:-?(unknown)}"
  echo "[ksu] register-only: the payload wrote its own appid; our call must override it, nothing else counts"
  repair_adb_tree
  UNLOAD_TRIED=0
  REG_N=0
  REG_OK=0
  REG_OK_EV=ksud_appid
  REG_HITS=0
  LAST_APPID=""
  UNVER=0
  # 已加载模块可能本来就把 appid 绑定到所选管理器（例如 payload 已写入目标包名）。
  # 此时 late-load 会静默返回 rc=0；先回读内核参数，严格等值即可直接确认，避免无谓 unload。
  _initial_appid=$(kernel_appid_confirmed)
  if [ -n "$_initial_appid" ]; then
    REG_OK=1
    REG_OK_APPID=$_initial_appid
    REG_OK_EV=kernel_param
    echo "[ksu] register: module already bound to target $MGR (kernel_param=$_initial_appid); no late-load needed"
  fi
  # 第二次起直接报 budget 耗尽 —— 9.255/9.291 的多 flag 阶梯等于不存在，
  # 第一组 flag 不对就永远注册不上。现在预算覆盖一整条阶梯（默认 8 次），
  # 可用 EXTRACTKIT_REG_MAX 覆盖；耗尽后仍然硬停，避免无限重试。
  REG_MAX=$EXTRACTKIT_REG_MAX
  [ -n "$REG_MAX" ] || REG_MAX=8
  REG_BUDGET=0
  reg_call() {
    _bin=$1
    shift
    if [ "$REG_N" -ge "$REG_MAX" ]; then
      echo "[ksu] register budget exhausted ($REG_MAX attempts) -> stop trying"
      REG_BUDGET=1
      return 6
    fi
    if [ "$UNLOAD_TRIED" = 0 ]; then
      UNLOAD_TRIED=1
      ksu_unload "$_bin"
    fi
    REG_N=$((REG_N + 1))
    echo "[ksu] register try $REG_N: $(basename "$_bin") $*"
    if [ -n "$RUNTO" ]; then _out=$($RUNTO "$_bin" "$@" 2>&1); else _out=$("$_bin" "$@" 2>&1); fi
    _rc=$?
    printf '%s\n' "$_out" | head -n 20 | while IFS= read -r _l; do echo "[ksu]   $_l"; done
    echo "[ksu] register try $REG_N rc=$_rc"
    _first=$(printf '%s\n' "$_out" | sed -n '1p')
    [ -n "$_first" ] && echo "[ksu] register try $REG_N first: $_first"
    _appid=$(appid_confirmed "$_out")
    _line=$(printf '%s\n' "$_out" | tr -d '\r' | grep -i 'set manager appid' | tail -n 1)
    if [ -n "$_line" ]; then
      REG_HITS=$((REG_HITS + 1))
      echo "[ksu] register try $REG_N appid: $_line"
      LAST_APPID="$_line"
    fi
    if [ -n "$_appid" ]; then
      # 唯一强判据：ksud 自己的 appid 确认行严格等于目标管理器（包名或 uid）。
      REG_OK_APPID=$_appid
      echo "[ksu] register try $REG_N confirmed appid=$_appid (ksud_appid, rc=$_rc)"
      return 0
    fi
    # 静默 rc=0 的新版 ksud 不再打印确认行：只接受内核参数对目标的严格回读；
    # 若输出明确指向另一个管理器则保持拒绝，不用旧参数覆盖冲突证据。
    if [ -z "$_line" ]; then
      _kernel_appid=$(kernel_appid_confirmed)
      if [ -n "$_kernel_appid" ]; then
        REG_OK_APPID=$_kernel_appid
        REG_OK_EV=kernel_param
        echo "[ksu] register try $REG_N confirmed appid=$_kernel_appid (kernel_param readback, rc=$_rc)"
        return 0
      fi
    fi
    if [ -n "$_line" ]; then
      echo "[ksu] register try $REG_N rejected: appid line is not $MGR (${MGR_UID_ENV:-?})"
    fi
    # 以下一律不算注册成功（/proc/modules 只说明模块在内核里）：
    #   - ksud 打印 "set manager appid" 但目标不是 $MGR / $MGR_UID_ENV
    #   - upstream 字样 "kernelsu.ko loaded successfully" / "KernelSU already loaded, skip loading ko"
    #   - rc=0 但没有任何 appid 确认行
    # rc=0 且无确认只说明“可能覆盖了但无法证明”，记 UNVER，最终 exit=6。
    if [ "$_rc" = 0 ]; then
      UNVER=1
      echo "[ksu] register try $REG_N rc=0 without confirmed appid -> NOT accepted as registered"
    fi
    return 1
  }
  # MapleSu 的是 libksud_ksu.so，名字里都没有 ksud，能力面也不一样。
  try_register() {
    _b=$1
    [ "$REG_BUDGET" = 1 ] && { echo "[ksu] register: budget spent, $(basename "$_b") not tried"; return 1; }
    # userspace/ksud/src/cli.rs (LateLoad { magica, allow_shell, post_magica,
    # kmi, package_name }).  Two flags are deliberately never passed:
    #  - the uid selector: upstream has no such argument, clap answers
    #  "unexpected argument", so any ladder level carrying it was dead on a
    #  real ksud build and it is gone for good;
    #  - the magica follow-up flag: it only restores adb properties after a
    #  magica late-load (magica::disable_adb_root), it is not a stage
    #  selector.
    _pn=0; _as=0; _r=1
    grep -qa -- '--package-name' "$_b" 2>/dev/null && _pn=1
    grep -qa -- '--allow-shell' "$_b" 2>/dev/null && _as=1
    [ $((_pn + _as)) -eq 0 ] && { _pn=$CAP_PN; _as=$CAP_AS; }
    echo "[ksu] register: candidate $(basename "$_b") flags pn=$_pn allow-shell=$_as"
    if [ "$_pn" = 1 ] && [ "$_as" = 1 ]; then
      reg_call "$_b" late-load --package-name "$MGR" --allow-shell; _r=$?
      [ "$_r" = 0 ] && return 0
    fi
    if [ "$_pn" = 1 ]; then
      reg_call "$_b" late-load --package-name "$MGR"; _rr=$?
      [ "$_rr" = 0 ] && return 0
    fi
    if [ "$_as" = 1 ]; then
      reg_call "$_b" late-load --allow-shell; _rr=$?
      [ "$_rr" = 0 ] && return 0
    fi
    reg_call "$_b" late-load; _rr=$?
    [ "$_rr" = 0 ] && return 0
    return 1
  }
  CAND_LIST="$KSUD"
  CAND_EXTRA=0
  if [ -f "$PROBE_DIR/candidates.all" ]; then
    for _p in $(sort -rn -k1,1 "$PROBE_DIR/candidates.all" 2>/dev/null | head -n 6 | awk '{print $3}'); do
      [ "$_p" = "$SRC" ] && continue
      case " $CAND_LIST " in *" $_p "*) continue ;; esac
      CAND_LIST="$CAND_LIST $_p"
      CAND_EXTRA=$((CAND_EXTRA + 1))
      [ "$CAND_EXTRA" -ge 3 ] && break
    done
  fi
  echo "[ksu] register: $(printf '%s\n' $CAND_LIST | grep -c .) candidate(s) queued (best first)"
  REG_IDX=0
  for _c in $CAND_LIST; do
    [ "$REG_OK" = 1 ] && break
    REG_IDX=$((REG_IDX + 1))
    if [ -f "$_c" ] && cp "$_c" "$BIN_DIR/cand$REG_IDX.new" 2>/dev/null && chmod 755 "$BIN_DIR/cand$REG_IDX.new" 2>/dev/null && mv -f "$BIN_DIR/cand$REG_IDX.new" "$BIN_DIR/cand$REG_IDX" 2>/dev/null && is_bin "$BIN_DIR/cand$REG_IDX"; then
      _run="$BIN_DIR/cand$REG_IDX"
    else
      rm -f "$BIN_DIR/cand$REG_IDX.new" 2>/dev/null
      _run=$_c
    fi
    if try_register "$_run"; then
      REG_OK=1
      KSUD=$_run
      echo "[ksu] register: winner $(basename "$_run") after $REG_N attempt(s)"
      break
    fi
  done
  # 没有任何“模块活着就补记成功”的兜底：REG_OK=1 只来自 ksud appid 行或内核参数严格等值。
  if [ "$REG_OK" = 0 ] && [ "$UNVER" = 1 ]; then
    echo "[ksu] register: rc=0 seen but no verifiable appid line; cannot prove the override"
    echo "[ksu] exit=6 (appid unverified)"
    leave 6
  fi
  if [ "$REG_OK" = 0 ]; then
    echo "[ksu] register: every candidate rejected every flag set; manager appid NOT re-registered"
    echo "[ksu] register: appid lines seen=$REG_HITS last=${LAST_APPID:-none}"
    echo "[ksu] register: help lines mentioning manager:"
    printf '%s\n' "$HELP" | grep -i -m8 -E 'manager|set-manager' | head -n 8 | while IFS= read -r _l; do echo "[ksu]   $_l"; done
    echo "[ksu] exit=4 (register failed)"
    leave 4
  fi
  mkdir -p "$PROBE_DIR" 2>/dev/null
  printf '%s:%s\n' "$MGR" "${MGR_UID_ENV:-?}" > "$PROBE_DIR/mgr_registered" 2>/dev/null
  chmod 0666 "$PROBE_DIR/mgr_registered" 2>/dev/null
  echo "[ksu] manager appid now: ${REG_OK_APPID:-?} (requested $MGR; evidence=$REG_OK_EV)"
  echo "[ksu] manager registered: $MGR (${MGR_UID_ENV:-?}) via $(basename "$KSUD")"
  # 机器可读强证据行（由 ek_finalize.sh 复核后消费）；enforce 由 finalize 统一恢复并复验。
  echo "EK_STAGE_REGISTERED mgr=$MGR appid=${REG_OK_APPID:-$MGR} evidence=$REG_OK_EV"
  leave 0
fi

# 8) 已加载就别重复 late-load（包名在加载时定死，换管理器要重启）
if grep -q "^$KON " /proc/modules; then
  echo "KSU_ALREADY"
  repair_adb_tree
  if [ -n "$KSUD" ] && [ -x "$KSUD" ] && ksu_unload "$KSUD"; then
    echo "[ksu] unloaded the preloaded module; re-loading with our manager"
    if [ -n "$RUNTO" ]; then _r1=$($RUNTO "$KSUD" late-load --package-name "$MGR" --allow-shell 2>&1); else _r1=$("$KSUD" late-load --package-name "$MGR" --allow-shell 2>&1); fi
    _rc1=$?
    printf '%s\n' "$_r1" | head -n 12 | sed 's/^/[ksu]   /'
    echo "[ksu] re-load rc=$_rc1 module_now=$(grep -c "^$KON " /proc/modules)"
    if grep -q "^$KON " /proc/modules; then
      # 模块回来不等于注册成功：re-load 参数带了 --package-name $MGR，还必须有严格 appid 证据。
      _re_appid=$(appid_confirmed "$_r1"); _re_ev=ksud_appid
      if [ -z "$_re_appid" ]; then _re_appid=$(kernel_appid_confirmed); _re_ev=kernel_param; fi
      if [ -n "$_re_appid" ]; then
        ksu_relabel /data/adb/ksud 2>/dev/null
        echo "[ksu] manager registered by re-load: $MGR (appid=$_re_appid evidence=$_re_ev)"
        echo "EK_STAGE_REGISTERED mgr=$MGR appid=$_re_appid evidence=$_re_ev"
        leave 0
      fi
      echo "[ksu] re-load left module live but no strict appid evidence; NOT registered"
    fi
  fi
  echo "[ksu] kernelsu already running; $MGR becomes registered only after reboot"
  echo "[ksu] hint=reboot"
  echo "[ksu] exit=7 (module live but manager NOT re-registered)"
  # 加载那一刻的旧值，调用方（ek143204_post.sh / chain）只看退出码，就把「部分成功」记成
  # 「注册完成」。改成 7：模块仍然算活（/proc/modules 判据不变），但不再冒充注册成功。
  leave 7
fi


# 9) 9.269: our own module loader (ko66.ko + insmod) is retired. Every family now
#    hands the late-load to the manager's own ksud, so nothing here pushes a .ko.
#    assets/payload/honor/* was deleted with the old payload line.

echo "[ksu] kmi=$KMI kernel=$KV mgr=$MGR"
# 模块签名强制：有些机型（荣耀/部分鸿蒙底包）默认打开，late-load 会被拒；
# 先临时关掉，无论成败都还原，避免留下「模块校验已关」的状态。
SIGF=/sys/module/module/parameters/sig_enforce
SIGV=""
if [ -w "$SIGF" ]; then
  SIGV=$(cat "$SIGF" 2>/dev/null)
  if echo 0 > "$SIGF" 2>/dev/null; then
    echo "[ksu] sig_enforce=$SIGV -> 0"
  else
    SIGV=""
  fi
fi
# 一次尝试：参数里已经带好 flag；注册成功的唯一标准 = 模块在 /proc/modules 且拿到严格 appid 强证据：
#   - ksud 本次输出 "set manager appid" 严格等于 $MGR / $MGR_UID_ENV（evidence=ksud_appid），或
#   - fresh late-load（flags 必须含 --package-name $MGR）后内核参数回读严格等值（evidence=kernel_param）。
# 模块出现但拿不到强证据 → unverified，绝不算成功。
TRY_N=0
LAST_RC=1
TRY_UNVER=0
VERIFY_APPID=""
VERIFY_EV=""
# 而这里每层最多 4 s（RUNTO）+ 0.9 s 轮询，8 层就能顶满；没有预算的话
# 一个 hang 住的 ksud 会让 stage 永远不写 done，看起来像「内核不适配」。
STAGE_T0=$(date +%s 2>/dev/null)
[ -n "$STAGE_T0" ] || STAGE_T0=0
stage_elapsed() {
  [ "$STAGE_T0" = 0 ] && { echo 0; return 0; }
  _n=$(date +%s 2>/dev/null)
  [ -n "$_n" ] || { echo 0; return 0; }
  echo $((_n - STAGE_T0))
}
try_load() {
  TRY_N=$((TRY_N + 1))
  VERIFY_APPID=""
  VERIFY_EV=""
  _el=$(stage_elapsed)
  if [ "$_el" -ge 30 ]; then
    echo "[ksu] stage time budget spent ($_el s) -> stop the ladder at try=$TRY_N"
    return 1
  fi
  _has_pn=0
  case " $* " in *" --package-name $MGR "*) _has_pn=1 ;; esac
  echo "[ksu] late-load try=$TRY_N flags=$* pn=$_has_pn (t+$_el s)"
  # 没有 PIPESTATUS，LAST_RC 会退化成 tail 的 0（假成功）。改成先取输出再取 rc。
  # 注释说的「每层最多 4 s」其实没生效，一个卡住的 ksud 会把 30 s 预算烧完才走。
  if [ -n "$RUNTO" ]; then _out=$($RUNTO "$KSUD" late-load "$@" 2>&1); else _out=$("$KSUD" late-load "$@" 2>&1); fi
  LAST_RC=$?
  printf '%s\n' "$_out" | tail -n 6 | sed 's/^/[ksu]   /'
  echo "[ksu] late-load try=$TRY_N rc=$LAST_RC"
  # 模块 init 有延迟：立刻 grep 往往还是空的（9.200 真机上就是这样，
  # 四条全报 rc=0 失败、结尾又打 KSU_LOADED）。这里等 0.3s，最多查 3 次。
  _i=0
  while [ $_i -lt 3 ]; do
    grep -q "^$KON " /proc/modules && break
    _i=$((_i + 1))
    sleep 0.3
  done
  if ! grep -q "^$KON " /proc/modules; then
    echo "[ksu] try=$TRY_N module absent after late-load rc=$LAST_RC"
    return 1
  fi
  echo "[ksu] try=$TRY_N module present in /proc/modules (not sufficient by itself)"
  if [ "$_has_pn" != 1 ]; then
    # 模块已在内核里但本次没带 --package-name $MGR：无法证明管理器注册。
    TRY_UNVER=1
    echo "[ksu] try=$TRY_N flags lack --package-name $MGR: module live but manager registration UNVERIFIED"
    return 1
  fi
  _appid=$(appid_confirmed "$_out"); _ev=ksud_appid
  if [ -z "$_appid" ]; then _appid=$(kernel_appid_confirmed); _ev=kernel_param; fi
  if [ -n "$_appid" ]; then
    VERIFY_APPID=$_appid
    VERIFY_EV=$_ev
    echo "[ksu] try=$TRY_N registered-verified appid=$_appid evidence=$_ev"
    return 0
  fi
  # 模块已加载但 appid 未被严格证实：继续换 flag 不会重新加载（只会 already loaded），
  # 只会烧时间并制造假成功；停梯，最终按 unverified 退出。
  TRY_UNVER=1
  echo "[ksu] try=$TRY_N module live but appid UNVERIFIED (no strict ksud line, kernel param != $MGR)"
  return 1
}

# ---- 安全模式：加载前临时禁用已有模块，避免某个模块把 kernelsu 堵在初始化 ----
SAFE_FLAG=/data/local/tmp/extract-kit/safe_mode
SAFE_LOG=/data/local/tmp/extract-kit/safe_restore.txt
SAFE=0
[ -f "$SAFE_FLAG" ] && SAFE=1
if [ "${EXTRACTKIT_SAFE_MODE:-0}" = 1 ]; then SAFE=1; fi
safe_restore() {
  [ -f "$SAFE_LOG" ] || return 0
  N_R=0
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    rm -f "$d/disable" 2>/dev/null && N_R=$((N_R + 1))
  done < "$SAFE_LOG"
  echo "[ksu] safe_mode: restored $N_R module(s)"
  rm -f "$SAFE_LOG"
}
if [ "$SAFE" = 1 ]; then
  : > "$SAFE_LOG"
  N_D=0
  for d in /data/adb/modules/*; do
    [ -d "$d" ] || continue
    [ -f "$d/disable" ] && continue
    echo "$d" >> "$SAFE_LOG"
    touch "$d/disable" 2>/dev/null && N_D=$((N_D + 1))
  done
  echo "[ksu] safe_mode: temporarily disabled $N_D module(s) (restored on success)"
fi

MGR_UID=$(stat -c %u "/data/data/$MGR" 2>/dev/null)
[ -n "$MGR_UID_ENV" ] && MGR_UID="$MGR_UID_ENV"
PUID=${MGR_UID:-0}
echo "[ksu] manager uid=$PUID (from /data/data/$MGR)"
# 顺序从“最具体”（能把包名固定下来的）到“最保守”（裸 late-load）。
# 成功后不再继续叠加，避免已经加载了还去重试报错。
TRY_OK=0
TRY_WIN=""
lvl() {
  [ "$TRY_OK" = 1 ] && return 0
  [ "$TRY_UNVER" = 1 ] && return 0
  if try_load "$@"; then TRY_OK=1; TRY_WIN="$*"; fi
  return 0
}
if [ "$CAP_PN" = 1 ]; then
  [ "$CAP_KMI" = 1 ] && [ "$CAP_AS" = 1 ] && lvl --kmi "$KMI" --allow-shell --package-name "$MGR"
  [ "$TRY_OK" = 0 ] && [ "$CAP_AS" = 1 ] && lvl --allow-shell --package-name "$MGR"
  [ "$TRY_OK" = 0 ] && [ "$CAP_KMI" = 1 ] && lvl --kmi "$KMI" --package-name "$MGR"
  [ "$TRY_OK" = 0 ] && lvl --package-name "$MGR"
fi
# userspace/ksud/src/cli.rs defines LateLoad with exactly {magica,
# allow_shell, post_magica, kmi, package_name}; clap rejects everything else
# with "unexpected argument", so those three levels could only ever produce a
# non-zero rc on a genuine ksud build.
if [ "$TRY_OK" = 0 ] && [ "$CAP_AS" = 1 ]; then
  [ "$CAP_KMI" = 1 ] && lvl --kmi "$KMI" --allow-shell
  [ "$TRY_OK" = 0 ] && lvl --allow-shell
fi
[ "$TRY_OK" = 0 ] && [ "$CAP_KMI" = 1 ] && lvl --kmi "$KMI"
[ "$TRY_OK" = 0 ] && lvl
echo "[ksu] late-load ladder ok=$TRY_OK winner=[$TRY_WIN] tries=$TRY_N unverified=$TRY_UNVER"
VERDICT=missing
if [ "$TRY_OK" = 1 ]; then
  VERDICT=verified
else
  RC=$LAST_RC
  echo "[ksu] late-load rc=$RC tries=$TRY_N"
fi
safe_restore
if [ -n "$SIGV" ]; then
  echo "$SIGV" > "$SIGF" 2>/dev/null && echo "[ksu] sig_enforce restored=$SIGV"
fi
if [ "$TRY_OK" != 1 ] && [ "$RC" != 0 ]; then
  KO=$KO_PICK
  if [ -n "$KO" ]; then
    echo "[ksu] fallback=insmod $KO (diagnostic load only; bare insmod cannot register the manager appid)"
    insmod "$KO" 2>&1 | tail -n 3
  fi
  if ! grep -q "^$KON " /proc/modules; then
    echo "[ksu] FATAL: late-load failed rc=$RC (no ladder level worked; this ksud rejects every flag set we detected)"
    leave 3
  fi
  echo "[ksu] module is live via fallback/insmod; manager registration still unverified"
fi
i=0
while [ $i -lt 50 ]; do
  grep -q "^$KON " /proc/modules && break
  i=$((i+1))
  sleep 0.1
done
if grep -q "^$KON " /proc/modules; then
  echo KSU_LOADED
  [ "$VERDICT" = verified ] || VERDICT=unverified
else
  echo KSU_MISSING
  VERDICT=missing
fi
if [ "$VERDICT" = missing ]; then
  safe_restore
  echo "[ksu] FATAL: $KON not present after late-load; manager $MGR not registered"
  leave 3
fi

# ---- zero panic_on_oops / panic_on_warn inside this boot ----
# An Android userspace reboot SIGKILLs every userspace process. Our parked fake-cred
# page is then torn down, which can raise an Oops; the kernel ships panic_on_oops=1,
# so that Oops turns a soft reboot into a full hardware reset and root is lost.
# Zero them from the ksu domain so a soft reboot is not upgraded to a full reboot.
# The kernel restores the defaults on every real reboot, hence the check runs each time.
for _k in panic_on_oops panic_on_warn; do
  _p=/proc/sys/kernel/$_k
  _v=$(cat "$_p" 2>/dev/null)
  if [ "$_v" = "0" ]; then
    echo "[ksu] $_k=0 (already)"
    continue
  fi
  # 收尾堵死在这里 —— 加 3 s 上限，超时就退回直接写（root 本来就写得动）。
  timeout 3 su -c "echo 0 > $_p" 2>/dev/null || echo 0 > "$_p" 2>/dev/null
  echo "[ksu] $_k=$(cat "$_p" 2>/dev/null) (was ${_v:-unreadable})"
done

# ---- 唯一注册成功出口：强证据证明行 + rc=0；enforce 恢复交给 ek_finalize.sh ----
case "$VERIFY_EV" in ksud_appid|kernel_param) ;; *) VERIFY_EV="" ;; esac
if [ "$VERDICT" = verified ] && [ "$TRY_OK" = 1 ] && [ -n "$VERIFY_APPID" ] && [ -n "$VERIFY_EV" ]; then
  echo "[ksu] manager registered: $MGR (${MGR_UID_ENV:-?}) evidence=$VERIFY_EV appid=$VERIFY_APPID"
  echo "EK_STAGE_REGISTERED mgr=$MGR appid=$VERIFY_APPID evidence=$VERIFY_EV"
  leave 0
fi
echo "[ksu] exit=6 (module live but manager appid unverified; enforce left for ek_finalize)"
leave 6
