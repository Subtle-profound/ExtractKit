#!/system/bin/sh
# EK-98260：官方 timer fake 凭据窗口（uid=0，不断言 SELinux 状态）→ 统一 finalizer。
# 本脚本不装载模块；EXTRACTKIT_LOADER=kopatch|lateload 由 ek_finalize.sh 执行。
set -u
# 9.763：原 ek98260_common.sh 合并进本脚本，单文件下发；仅日志/步骤/失败出口，不装载模块。
WORK=${WORK:-/data/local/tmp/ek98260/work}
BUNDLE=${BUNDLE:-/data/local/tmp/ek98260/bundle}
MGR=${MGR:-$BUNDLE/mgr}
mkdir -p "$WORK" 2>/dev/null || true
emit() { printf '@@%s|%s|%s\n' "${1:-}" "${2:-}" "${3:-}"; }
step() { emit STEP "${1:-}" "${2:-}"; printf '==> %s %s\n' "${1:-}" "${2:-}"; }
ok() { emit OK "${1:-}" "${2:-}"; printf '[OK] %s %s\n' "${1:-}" "${2:-}"; }
fail() { emit FAIL "${1:-}" "${2:-}"; printf '[FAIL] %s %s\n' "${1:-}" "${2:-}"; exit "${3:-1}"; }
chmodx() { chmod 755 "$@" 2>/dev/null || true; }
need_file() { [ -r "$1" ] || fail missing_file "$1" 2; }
BUNDLE=${BUNDLE:-/data/local/tmp/ek98260/bundle}
WORK=${WORK:-/data/local/tmp/ek98260/work}
BIN=${BIN:-$BUNDLE/bin}
MGR=${MGR:-$BUNDLE/mgr}
PKG=${PKG:-me.weishu.kernelsu}
RELEASE=${RELEASE:-$(uname -r)}
KSUD=${KSUD:-$MGR/ksud}
EXP=$BIN/ek98260
LMODE=${EXTRACTKIT_LOADER:-lateload}
STAGE=${EXTRACTKIT_STAGE:-/data/local/tmp/extract-kit/ksu_stage.sh}
FIN_DIR=${EXTRACTKIT_FIN_DIR:-/data/local/tmp/ekfin}
FINALIZE=${EXTRACTKIT_FINALIZE_SH:-/data/local/tmp/extract-kit/ek_finalize.sh}
case "$LMODE" in kopatch|lateload) ;; *) fail bad_loader "bad loader $LMODE" 2 ;; esac
step preflight "EK-98260 official timer · $LMODE"
rel=$(uname -r)
[ -n "$RELEASE" ] || fail no_release "" 2
[ "$rel" = "$RELEASE" ] || fail bad_kernel "got=$rel want=$RELEASE" 2
for f in "$EXP" "$FINALIZE" "$STAGE" "$KSUD"; do need_file "$f"; done
[ -s "$MGR/manager.ko" ] || fail no_manager_ko "$MGR/manager.ko" 2
[ -s "$MGR/meta" ] || fail no_manager_meta "$MGR/meta" 2
if [ "$LMODE" = kopatch ]; then [ -s "${SYMS:-}" ] || fail no_syms "$SYMS" 2; fi
chmodx "$EXP"
ok preflight "release=$rel mode=$LMODE mgr=$PKG"
step root_window "official timer: uid=0"
FL=$WORK/ek98260-official.log
rm -f "$FL"
export WORK BUNDLE MGR PKG RELEASE EXTRACTKIT_LOADER="$LMODE" EXTRACTKIT_STAGE="$STAGE" EXTRACTKIT_FIN_DIR="$FIN_DIR"
export EXTRACTKIT_MGR="$PKG" EXTRACTKIT_KSUD_PATH="$KSUD" EXTRACTKIT_FINALIZE_SH="$FINALIZE" EXTRACTKIT_SLIDE_LOG="$FL"
export EXTRACTKIT_98260_PROFILE="${EXTRACTKIT_98260_PROFILE:-$BUNDLE/ek98260.profile}"
[ -n "${SYMS:-}" ] && export EXTRACTKIT_SYMS="$SYMS"
if command -v setsid >/dev/null 2>&1; then setsid "$EXP" fake >"$FL" 2>&1 </dev/null &
else ( trap '' HUP; "$EXP" fake >"$FL" 2>&1 </dev/null & ); fi
WAIT_S=${WAIT_S:-900}
i=0; ticks=$((WAIT_S * 4)); done=0
while [ "$i" -lt "$ticks" ]; do
  sleep 0.25; i=$((i+1))
  if grep -q '^EK_FINALIZE=' "$FL" 2>/dev/null; then done=1; break; fi
done
# 子进程输出只能作为带前缀的日志。不能让它写的 @@OK| / @@DONE| 被 App 当成链协议：
# 成功协议只由本脚本在核验完强证据后发出。
while IFS= read -r line || [ -n "$line" ]; do printf '[official-timer] %s\n' "$line"; done < "$FL"
[ "$done" = 1 ] || fail timeout "official timer/finalizer did not finish" 5
step verify "root window and finalizer proof"
grep -qE '^\[+\] EK98260_ROOT_WINDOW uid=0 euid=0 enforce=[01]$' "$FL" || fail root_window_unverified "" 6
OKLINE="EK_FINALIZE=OK mode=$LMODE mgr=$PKG enforce=1 registered=verified"
[ "$(grep -cxF "$OKLINE" "$FL")" = 1 ] || fail finalize_unverified "" 6
if grep -q '^EK_FINALIZE=FAIL' "$FL"; then fail finalize_unverified "" 6; fi
ok finalize "$OKLINE"
echo KSU_CHAIN_OK
emit DONE final "official timer -> uid=0 -> $LMODE loader -> registered enforce=1"
