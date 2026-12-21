#!/system/bin/sh
# CVE-2026-98260 动态适配 route：上游 cve98260.c（NDK 重编）直接读 CVE98260_PROFILE JSON，
# 用本机 boot.img 标定的 selinux_state / timer/task site / cred_low21 现算 slide；
# KSU 加载由 C 内 ko_patch_cli + finit_module + ksu_su_cmd + root_stage 完成，
# 成功只认 /proc/modules 里的 kernelsu。环境变量沿用 M6Runner 的 env。
set -u
SELF_DIR=${0%/*}
. "${COMMON_SH:-$SELF_DIR/common.sh}"

BIN=${BIN:-$BUNDLE/bin}
MGR=${MGR:-$BUNDLE/mgr}
RELEASE=${RELEASE:-$(uname -r)}
PROFILE=${PROFILE:-$BUNDLE/profiles/98260.json}
KSUD=${KSUD:-$MGR/ksud}
SYMS=${SYMS:-$BUNDLE/syms/$RELEASE.txt}
FLAVOR=${FLAVOR:-kernelsu}
EXP=${EXP:-$BIN/exploit-98260-dyn}
KOPATCH=${KOPATCH:-$BIN/kopatch}
SUCLIENT=${SUCLIENT:-$BIN/su98260}

# ---- 0) preflight ----
step preflight "环境检查"
rel=$(uname -r)
[ -n "$RELEASE" ] || fail meta_no_release "" 2
[ "$rel" = "$RELEASE" ] || fail bad_kernel "got=$rel want=$RELEASE" 2
case "$RELEASE" in
  *-geea2a15bc40e) fail kernel_fixed "CVE-2026-98260 在 MagicOS 11.0.0.125 已修复，禁止开火" 2 ;;
esac
for f in "$EXP" "$KOPATCH" "$SYMS" "$PROFILE"; do need_file "$f"; done
chmodx "$EXP" "$KOPATCH"
mod_live kernelsu && fail ksu_already_live "need a clean boot" 2
check_armed
ok preflight "release=$rel uptime=$(uptime_s)s pkg=$PKG"

# ---- 1) ko_patch manager LKM before firing ----
KO_OUT="$WORK/ko.patched.ko"
LMODE=${EXTRACTKIT_LOADER:-kopatch}
SLIDE="${SLIDE:-0}"
if [ "$LMODE" = "kopatch" ]; then
  step kopatch "修补管理器 LKM"
  # 上游用 CVE_KSU_KO/CVE_KSU_PATCHED/CVE_KSU_SYMS/CVE_KREL 四个 env 调 ko_patch_cli；
  # C 内部从 timer site 现算 slide，route 不需要 --check，也不读 check.json。
  rm -f "$KO_OUT"
  "$KOPATCH" "$MGR/manager.ko" "$KO_OUT" "$SYMS" "$SLIDE" "$RELEASE" \
    --no-verify --no-track --flavor "$FLAVOR" >"$WORK/kopatch.txt" 2>&1
  kp=$?
  log "kopatch_rc=$kp $(grep -E 'PATCHED=' "$WORK/kopatch.txt" | tail -1)"
  grep -qE 'PATCHED=[0-9]+ MISSING=0' "$WORK/kopatch.txt" || {
    cat "$WORK/kopatch.txt" >>"$LOG" 2>/dev/null; fail ko_patch_miss "rc=$kp" 4; }
  ok kopatch "$(grep -E 'PATCHED=' "$WORK/kopatch.txt" | tail -1)"
else
  log "loader=lateload: skip kopatch (C 内 finit_module 承载)"
fi

# ---- 2) fire (detached, upstream C does the full chain) ----
step fire "开火（上游动态 profile）"
attempt=0
HIT=0
ACTIVE_FL=""
CLEAN_RETRIES=${CLEAN_RETRIES:-2}
WAIT_S=${WAIT_S:-240}
while [ "$attempt" -le "$CLEAN_RETRIES" ] && [ "$HIT" = 0 ]; do
  attempt=$((attempt+1))
  FL="$WORK/fire-dyn.log"
  [ "$attempt" -gt 1 ] && FL="$WORK/fire-dyn.log.$attempt"
  rm -f "$FL"
  mark_armed
  cat >"$WORK/fire.dyn.sh" <<EOF
#!/system/bin/sh
cd "$WORK" || exit 1
export CVE_ROOT_SCRIPT=/data/local/tmp/extract-kit/ksu_stage.sh
export CVE_KSU_MODE=1
export CVE_KSU_KO="$MGR/manager.ko"
export CVE_KSU_PATCHED="$KO_OUT"
export CVE_KSU_SYMS="$SYMS"
export CVE_KREL="$RELEASE"
"$EXP" >"$FL" 2>&1
EOF
  chmodx "$WORK/fire.dyn.sh"
  if command -v setsid >/dev/null 2>&1; then
    setsid sh "$WORK/fire.dyn.sh" </dev/null >/dev/null 2>&1 &
  else
    ( trap '' HUP; sh "$WORK/fire.dyn.sh" </dev/null >/dev/null 2>&1 & )
  fi
  log "fired attempt=$attempt (detached, upstream C)"
  ticks=$((WAIT_S * 4)); i=0; outcome=""
  while [ "$i" -lt "$ticks" ]; do
    sleep 0.25; i=$((i+1))
    if mod_live kernelsu; then outcome=module_live; break; fi
    [ $((i % 4)) -eq 0 ] || continue
    if grep -q 'KSU_CHAIN_FAIL' "$FL" 2>/dev/null; then outcome=chain_fail; break; fi
    if grep -q 'KSU_CHAIN_OK' "$FL" 2>/dev/null; then outcome=chain_ok; break; fi
    if grep -q 'no matching kernel profile' "$FL" 2>/dev/null; then outcome=no_profile; break; fi
    if ! pidof exploit-98260-dyn >/dev/null 2>&1; then
      sleep 1
      if mod_live kernelsu; then outcome=module_live; elif grep -q 'KSU_CHAIN_OK' "$FL" 2>/dev/null; then outcome=chain_ok; else outcome=clean; fi
      break
    fi
  done
  [ -n "$outcome" ] || outcome=timeout
  waited_s=$(( (i + 3) / 4 ))
  log "fire attempt=$attempt outcome=$outcome waited=${waited_s}s"
  tail -30 "$FL" >>"$LOG" 2>/dev/null
  if [ "$outcome" = module_live ] || [ "$outcome" = chain_ok ]; then
    HIT=1; ACTIVE_FL="$FL"
  elif [ "$outcome" = no_profile ] || [ "$outcome" = chain_fail ]; then
    fail "$outcome" "see fire-dyn.log" 5
  elif [ "$outcome" = clean ]; then
    if [ "$attempt" -gt "$CLEAN_RETRIES" ]; then fail clean_retries_exhausted "" 5; fi
    log "clean failure -> auto retry $attempt/$CLEAN_RETRIES"; sleep 1
  else
    fail "$outcome" "kernel touched or still alive; no auto-retry" 5
  fi
done
[ "$HIT" = 1 ] || fail no_module "" 5
[ -n "$ACTIVE_FL" ] || ACTIVE_FL="$WORK/fire-dyn.log"

# ---- 3) verify module (success gate: /proc/modules only) ----
step verify "模块校验"
if ! mod_live kernelsu; then fail no_kernelsu_module "after upstream chain" 6; fi
ok crown "kernelsu live in /proc/modules"

# ---- 4) restore enforce ----
enf=$(getenforce 2>/dev/null)
if [ "$enf" != "Enforcing" ]; then
  "$SUCLIENT" -c "echo 1 > /sys/fs/selinux/enforce" >"$WORK/enforce.txt" 2>&1 || true
  sleep 0.2
  log "enforce_restore=$(getenforce 2>/dev/null)"
fi
final_report
