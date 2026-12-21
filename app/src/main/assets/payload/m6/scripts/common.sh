#!/system/bin/sh
# m6forge common on-device helpers. Sourced by route scripts.
# Protocol lines (parsed by the App):
#   @@STEP|<id>|<title>  @@OK|<id>|<detail>  @@WARN|<id>|<detail>  @@FAIL|<id>|<detail>
set -u

WORK=${WORK:-/data/local/tmp/m6forge/work}
BUNDLE=${BUNDLE:-/data/local/tmp/m6forge/bundle}
MGR=${MGR:-$BUNDLE/mgr}
LOG=${LOG:-$WORK/run.log}
BIN="$BUNDLE/bin"
mkdir -p "$WORK" 2>/dev/null || true
: >"$LOG" 2>/dev/null || true

_log() { printf '%s\n' "$*" >>"$LOG" 2>/dev/null || true; }
emit() { printf '@@%s|%s|%s\n' "${1:-}" "${2:-}" "${3:-}"; _log "@@${1:-}|${2:-}|${3:-}"; }
step() { emit STEP "${1:-}" "${2:-}"; printf '==> %s %s\n' "${1:-}" "${2:-}"; }
ok()   { emit OK "${1:-}" "${2:-}"; printf '[OK] %s %s\n' "${1:-}" "${2:-}"; }
warn() { emit WARN "${1:-}" "${2:-}"; printf '[WARN] %s %s\n' "${1:-}" "${2:-}"; }
log()  { printf '%s\n' "$*"; _log "$*"; }
fail() { emit FAIL "${1:-}" "${2:-}"; printf '[FAIL] %s %s\n' "${1:-}" "${2:-}"; exit "${3:-1}"; }

chmodx() { chmod 755 "$@" 2>/dev/null || true; }
need_file() { [ -r "$1" ] || fail missing_file "$1" 2; }
mod_live() { grep -q "^$1 " /proc/modules 2>/dev/null; }
mod_count() { grep -cE "^($1) " /proc/modules 2>/dev/null || true; }
boot_id() { cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
uptime_s() { cut -d. -f1 /proc/uptime 2>/dev/null; }
meta_val() { sed -n "s/^$1=//p" "$MGR/meta" 2>/dev/null | head -1; }

# Validate every MODARGS key is declared by the manager LKM (parmtype=).
check_modargs() {
  for kv in $1; do
    key=${kv%%=*}
    grep -a -q "parmtype=$key:" "$2" || fail "unknown_param_$key" "lkm does not declare $key" 2
  done
}

# One-shot gate: refuse when this boot already fired.
check_armed() {
  _bid=$(boot_id)
  if [ -f "$WORK/armed" ] && [ "$(cat "$WORK/armed" 2>/dev/null)" = "$_bid" ]; then
    fail already_fired_this_boot "boot_id=$_bid" 2
  fi
}

mark_armed() { boot_id >"$WORK/armed"; }

# check a hex slide is 2 MiB aligned (linker alignment on this kernel).
check_slide_align() {
  case "$1" in
    0x*[02468ace]00000) return 0 ;;
    *) return 1 ;;
  esac
}

# Optional SUSFS guard LKM (after su is available). Returns 0 always.
maybe_susfs() {
  [ "${DYN_SUSFS:-0}" = 1 ] || return 0
  _ver="${DYN_SUSFS_VER:-23}"
  _local="${DYN_SUSFS_LOCAL:-0}"
  _probe="${DYN_SUSFS_PROBE:-0}"
  _tag="${DYN_SUSFS_TAG:-local}"
  if [ "$_local" = 1 ]; then
    _ko="$BIN/susfs_local_guard_lkm.ko"
    _ins="$BIN/susfs_local_insmod"
    _to=90
    if [ "$_probe" = 1 ]; then
      _args="-p '$_ko' expose_proc=1"
      log "susfs 本地版本 $_tag (loader -p)"
    else
      _args="'$_ko' expose_proc=1"
      log "susfs 本地版本 $_tag"
    fi
  elif [ "$_ver" = 24 ]; then
    _ko="$BIN/susfs24_guard_lkm.ko"
    _ins="$BIN/susfs24_insmod"
    _to=90
    _args="-p '$_ko' expose_proc=1"
    log "susfs 2.4.0-r8 (experimental): loader -p required"
  else
    _ver=23
    _ko="$BIN/susfs_guard_lkm.ko"
    _ins="$BIN/susfs_insmod"
    _to=60
    _args="'$_ko' expose_proc=1"
  fi
  if [ -e /proc/susfs_path ] || [ -d /sys/module/susfs_guard_lkm ]; then
    ok susfs "already loaded"
    return 0
  fi
  if [ ! -f "$_ko" ] || [ ! -x "$_ins" ]; then
    warn susfs "asset missing (v$_ver ko/insmod)"
    return 0
  fi
  step susfs "加载 SUSFS $_ver guard LKM"
  # susfs_insmod 自己保存/置 0/恢复 kptr_restrict，且会按 kallsyms 解符号 + 失败时改 vermagic 重试一次。
  # 内置 2.3 (r18.9-1) loader 无 -p；2.4 (r8) 及本地 2.4+ loader 必须带 -p，否则 hook map 全 0 走 fallback。
  "$SUCALL" "timeout $_to '$_ins' $_args" >"$WORK/susfs.txt" 2>&1
  _rc=$?
  sleep 1
  if [ "$_ver" = 24 ] || { [ "$_local" = 1 ] && [ "$_probe" = 1 ]; }; then
    log "susfs 2.4+ 与 ksuselhide 的 selinux_hide 层可能叠加（需真机验证）"
  fi
  # 模块会隐藏自己：/proc/modules 看不到是正常的；root 下看 sysfs / proc 节点
  _sysfs=$("$SUCALL" '[ -d /sys/module/susfs_guard_lkm ] && echo 1 || echo 0' 2>/dev/null | tail -1)
  _proc=$("$SUCALL" '[ -e /proc/susfs_path ] && echo 1 || echo 0' 2>/dev/null | tail -1)
  log "susfs rc=$_rc sysfs=${_sysfs:-0} proc=${_proc:-0}"
  if [ "$_rc" = 0 ] && [ "$_sysfs" = 1 ]; then
    ok susfs "sysfs=1 proc=${_proc:-0}"
  else
    warn susfs "load failed rc=$_rc"
    tail -8 "$WORK/susfs.txt" >>"$LOG" 2>/dev/null || true
    dmesg 2>/dev/null | grep -iE 'susfs|Unknown symbol|disagrees|invalid module' | tail -5 >>"$LOG" 2>/dev/null || true
  fi
  return 0
}

# Optional SELinux hide bridge: feature first, then insmod (never rmmod).
maybe_selhide() {
  [ "${DYN_SELHIDE:-1}" = 1 ] || return 0
  [ -f "$BIN/ksuselhide.ko" ] || return 0
  step selhide "启用 selinux_hide"
  ( "$SUCALL" "/data/adb/ksud feature set selinux_hide 1" 2>&1; echo "RC=$?" ) \
    | tee "$WORK/selhide_feat.txt"
  log "selhide_feature=$(tail -1 "$WORK/selhide_feat.txt" 2>/dev/null)"
  ( "$SUCALL" "insmod '$BIN/ksuselhide.ko'" 2>&1; echo "RC=$?" ) \
    | tee "$WORK/selhide_ins.txt"
  log "selhide_rc=$(tail -1 "$WORK/selhide_ins.txt" 2>/dev/null) live=$(mod_count ksuselhide)"
  if [ "$(mod_count ksuselhide)" = 1 ]; then ok selhide live; else warn selhide "ksuselhide not live"; fi
}

# Optional FinaSU feature handler repair: only when kernel_umount is unsupported.
maybe_ksufeature() {
  [ "${DYN_KSUFEATURE:-1}" = 1 ] || return 0
  [ -f "$BIN/ksufeature.ko" ] || return 0
  _fc=$("$SUCALL" "/data/adb/ksud feature check kernel_umount" 2>&1 | head -1)
  case "$_fc" in
    *unsupported*)
      step ksufeature "补注册 kernel_umount / su_compat"
      ( "$SUCALL" "insmod '$BIN/ksufeature.ko'" 2>&1; echo "RC=$?" >"$WORK/ksufeature.rc" ) \
        | tee "$WORK/ksufeature.txt"
      log "ksufeature_rc=$(sed 's/RC=//' "$WORK/ksufeature.rc" 2>/dev/null) live=$(mod_count ksufeature)"
      _fc2=$("$SUCALL" "/data/adb/ksud feature check kernel_umount" 2>&1 | head -1)
      log "ksufeature_check=$_fc2"
      if echo "$_fc2" | grep -q 'supported'; then ok ksufeature "kernel_umount=supported"; else warn ksufeature "not supported"; fi
      ;;
    *) log "ksufeature skip ($_fc)" ;;
  esac
  return 0
}

# Optional ksuhook probe_mode switch ("去探针"): full=7 kprobes (stat/access su fakes),
# min=3 kprobes (execve/execveat/setresuid only; stat/access return real ENOENT).
maybe_ksuhook_mode() {
  _m="${KSUHOOK_MODE:-full}"
  [ "${DYN_NOPROBE:-0}" = 1 ] && _m=min
  case "$_m" in full|min) ;; *) warn ksuhook_mode "bad mode=$_m"; return 0 ;; esac
  [ -f /sys/module/ksuhook/parameters/probe_mode ] || return 0
  _cur=$("$SUCALL" 'cat /sys/module/ksuhook/parameters/probe_mode' 2>/dev/null | tail -1)
  if [ "$_cur" = "$_m" ]; then
    ok ksuhook_mode "$_m"
    return 0
  fi
  step ksuhook_mode "切换 ksuhook 探针档 $_m"
  ( "$SUCALL" "echo '$_m' > /sys/module/ksuhook/parameters/probe_mode" 2>&1; echo "RC=$?" >"$WORK/ksuhook_mode.rc" ) \
    | tee "$WORK/ksuhook_mode.txt"
  _now=$("$SUCALL" 'cat /sys/module/ksuhook/parameters/probe_mode' 2>/dev/null | tail -1)
  log "ksuhook_mode=${_now:-?} rc=$(sed 's/RC=//' "$WORK/ksuhook_mode.rc" 2>/dev/null)"
  if [ "$_now" = "$_m" ]; then ok ksuhook_mode "$_m"; else warn ksuhook_mode "expected=$_m actual=${_now:-?}"; fi
  return 0
}

# Crown the manager: pass native check + fallback to ksud manager add.
CROWN_STATE=skipped
maybe_crown() {
  [ "${DYN_CROWN_MANAGER:-1}" = 1 ] || return 0
  [ -n "$PKG" ] && [ -n "$CERT_SHA256" ] || return 0
  [ -f "$BUNDLE/scripts/ensure_manager.sh" ] || return 0
  step crown "管理器加冕"
  "$SUCALL" "sh '$BUNDLE/scripts/ensure_manager.sh' '$PKG' '$CERT_SIZE' '$CERT_SHA256' '/data/adb/ksud' '$MANAGER_AUTH'" \
    2>&1 | tee "$WORK/manager.txt"
  _tail=$(tail -1 "$WORK/manager.txt" 2>/dev/null)
  log "manager_crown=$_tail"
  if grep -q '\[mgr\] OK' "$WORK/manager.txt" 2>/dev/null; then
    CROWN_STATE=ok
    ok crown "$_tail"
  else
    CROWN_STATE=failed
    warn manager_no_ksu_fd "$_tail"
  fi
}

# su verification through sucall (direct execve, avoids execveat path).
maybe_sucheck() {
  [ "${DYN_SU_CHECK:-1}" = 1 ] || return 0
  step sucheck "验证 su"
  ( "$SUCALL" 'id; cat /proc/self/attr/current; echo' 2>&1; echo "RC=$?" ) \
    | tee "$WORK/sucheck.txt"
  _last=$(tr '\n' ' ' <"$WORK/sucheck.txt" 2>/dev/null)
  log "sucheck=$_last"
  if grep -q 'uid=0(root).*context=u:r:ksu:s0' "$WORK/sucheck.txt" 2>/dev/null; then
    ok sucheck "uid=0 u:r:ksu:s0"
  else
    warn sucheck_unexpected "$_last"
  fi
}

# HONOR hyperhold panic guard (ko-dynpatch hme_fix.ko): kretprobe on
# hyperhold_zsmalloc coerces zs_malloc ERR_PTR(-EINVAL) -> NULL so callers take
# their existing `!handle` path instead of calling zs_map_object(pool, -22).
# Load once after su is available; the module self-keeps (__module_get), no rmmod.
maybe_hme_fix() {
  [ "${DYN_HME_FIX:-1}" = 1 ] || return 0
  [ -f "$BIN/hme_fix.ko" ] || return 0
  step hme_fix "加载 hme_fix（Honor hyperhold panic 防护）"
  if mod_live hme_fix; then
    ok hme_fix "already live"
    return 0
  fi
  ( "$SUCALL" "insmod '$BIN/hme_fix.ko'" 2>&1; echo "RC=$?" >"$WORK/hme_fix.rc" ) \
    | tee "$WORK/hme_fix.txt"
  log "hme_fix_rc=$(sed 's/RC=//' "$WORK/hme_fix.rc" 2>/dev/null) live=$(mod_count hme_fix)"
  if [ "$(mod_count hme_fix)" = 1 ]; then
    ok hme_fix live
  else
    warn hme_fix "not live rc=$(sed 's/RC=//' "$WORK/hme_fix.rc" 2>/dev/null)"
  fi
  return 0
}

final_report() {
  _enf=$(getenforce 2>/dev/null)
  _mods=$(grep -cE '^(kernelsu|ksuhook|ksuselhide|ksufeature|hme_fix) ' /proc/modules 2>/dev/null)
  log "FINAL enforce=$_enf modules=$_mods uptime=$(uptime_s)"
  _detail="enforce=$_enf modules=$_mods"
  [ "$CROWN_STATE" = "failed" ] && _detail="$_detail · crown=FAILED（管理器未加冕）"
  emit DONE "final" "$_detail"
}
