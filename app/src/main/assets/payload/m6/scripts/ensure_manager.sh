#!/system/bin/sh
# Authorize a manager package and make sure a restarted manager process gets
# the ksu_driver fd. Run as root after main KO + ksuhook are live.
# usage: ensure_manager.sh <pkg> <cert_size> <cert_sha256> [ksud] [auto|dynamic]
#   auto    = stock APK cert is built into its own LKM (skip ksud manager add)
#   dynamic = third-party manager cert / dynamic-manager fork (ksud manager add)
set -u
PKG=${1:-}; CS=${2:-}; CH=${3:-}; KSUD=${4:-/data/adb/ksud}; MODE=${5:-${MANAGER_AUTH:-auto}}
[ -n "$PKG" ] && [ -n "$CS" ] && [ -n "$CH" ] || {
  echo "[mgr] usage: ensure_manager.sh <pkg> <cert_size> <cert_sha256> [ksud] [auto|dynamic]"; exit 2; }
[ -x "$KSUD" ] || { echo "[mgr] FAIL no ksud at $KSUD"; exit 2; }

one_line() { printf '%s' "${1:-}" | tr '\n' ' ' | cut -c1-180; }

pids_of() { pidof "$PKG" 2>/dev/null; }

MGR_PID=""
has_fd() {
  for p in $(pids_of); do
    if ls -l "/proc/$p/fd" 2>/dev/null | grep -q 'ksu_driver'; then
      MGR_PID=$p
      return 0
    fi
  done
  return 1
}

stop_mgr() {
  out=$(am force-stop "$PKG" 2>&1); rc=$?
  ol=$(one_line "$out")
  echo "[mgr] force-stop rc=$rc ${ol:+out=$ol}"
  i=0
  while [ "$i" -lt 10 ] && [ -n "$(pids_of)" ]; do sleep 0.2; i=$((i+1)); done
}

launch_mgr() {
  launched=0
  if command -v monkey >/dev/null 2>&1; then
    out=$(monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 2>&1); rc=$?
    echo "[mgr] monkey rc=$rc"
    if [ "$rc" -eq 0 ]; then launched=1; else ol=$(one_line "$out"); echo "[mgr] monkey out=$ol"; fi
  fi
  if [ "$launched" -eq 0 ] || [ -z "$(pids_of)" ]; then
    act=$(cmd package resolve-activity --brief "$PKG" 2>/dev/null | tail -1)
    if [ -n "$act" ]; then
      out=$(am start -n "$act" 2>&1); rc=$?
      ol=$(one_line "$out")
      echo "[mgr] am start -n $act rc=$rc ${ol:+out=$ol}"
    else
      echo "[mgr] WARN no launcher activity resolved for $PKG"
    fi
  fi
}

wait_fd() {
  secs=${1:-15}
  i=0
  lim=$((secs * 4))
  while [ "$i" -lt "$lim" ]; do
    if has_fd; then
      echo "[mgr] OK pkg=$PKG pid=$MGR_PID fd=ksu_driver"
      return 0
    fi
    sleep 0.25
    i=$((i+1))
  done
  return 1
}

restart_mgr() {
  stop_mgr
  launch_mgr
  wait_fd 15
}

if has_fd; then
  echo "[mgr] OK pkg=$PKG pid=$MGR_PID fd=ksu_driver (already)"; exit 0
fi

echo "[mgr] authorize pkg=$PKG cert_size=$CS cert_sha256=$CH mode=$MODE"
add_err=""
if [ "$MODE" = dynamic ]; then
  out=$("$KSUD" manager add "$PKG" "$CS" "$CH" 2>&1); rc=$?
  ol=$(one_line "$out")
  echo "[mgr] ksud manager add rc=$rc ${ol:+out=$ol}"
  if [ "$rc" -eq 0 ]; then
    "$KSUD" manager set-enabled true 2>/dev/null || echo "[mgr] WARN set-enabled rc=$?"
  else
    echo "[mgr] WARN dynamic manager add failed; falling back to native crown check"
  fi
  if restart_mgr; then exit 0; fi
else
  # stock manager: LKM verifies the APK certificate itself (search_manager)
  if restart_mgr; then exit 0; fi
  # fallback for forks that still need an explicit dynamic-manager entry
  echo "[mgr] WARN no ksu_driver fd after native crown; trying ksud manager add"
  out=$("$KSUD" manager add "$PKG" "$CS" "$CH" 2>&1); rc=$?
  ol=$(one_line "$out")
  echo "[mgr] ksud manager add rc=$rc ${ol:+out=$ol}"
  if [ "$rc" -eq 0 ]; then
    "$KSUD" manager set-enabled true >/dev/null 2>&1 || true
    if restart_mgr; then exit 0; fi
  fi
  # one final explicit cold start (covers slow cold start / launcher fallback)
  echo "[mgr] retrying manager launch"
  if restart_mgr; then exit 0; fi
fi

pids=$(pids_of)
echo "[mgr] WARN no ksu_driver fd for $PKG (pid=${pids:-none} mode=$MODE)"
for p in $pids; do
  n=$(ls "/proc/$p/fd" 2>/dev/null | wc -l | tr -d ' ')
  echo "[mgr] pid=$p fds=${n:-0}"
done
dmesg 2>/dev/null | grep -iE 'KernelSU|manager|crown' | tail -8 | while IFS= read -r l; do
  echo "[mgr] dmesg $l"
done
echo "[mgr] hint: verify the installed manager APK matches the carved LKM / certificate"
exit 1
