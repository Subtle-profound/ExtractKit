#!/system/bin/sh
# ExtractKit shared registration stage: resolve ONLY the selected manager package,
# then prove its appid with a strict ksud line or kernel parameter readback.
# Inputs: EXTRACTKIT_MGR (required), EXTRACTKIT_KO_NAME, EXTRACTKIT_MGR_UID,
#         EXTRACTKIT_REGISTER_ONLY, EXTRACTKIT_APP_ROOT, EXTRACTKIT_KMI,
#         EXTRACTKIT_RESOLVE_ONLY (prints the package-owned ksud path and exits).
# This script never changes SELinux enforce, sysctl/module parameters or /data/adb.
# Success emits exactly one EK_STAGE_REGISTERED line and exits 0; enforce is restored
# by ek_finalize.sh only after it verifies uid=0, enforce=0 and that proof line.
set -u

MGR=${EXTRACTKIT_MGR:-}
KON=${EXTRACTKIT_KO_NAME:-kernelsu}
KON=${KON%.ko}
APP_ROOT=${EXTRACTKIT_APP_ROOT:-/data/app}
REGISTER_ONLY=${EXTRACTKIT_REGISTER_ONLY:-0}
DRYRUN=${EXTRACTKIT_DRYRUN:-0}
PROBE_ONLY=${EXTRACTKIT_PROBE_ONLY:-0}
RESOLVE_ONLY=${EXTRACTKIT_RESOLVE_ONLY:-0}
[ -n "$KON" ] || KON=kernelsu

case "$MGR" in ''|.*|*..*|*[!A-Za-z0-9._-]*) echo "[ksu] invalid EXTRACTKIT_MGR"; exit 2;; esac
case "$KON" in ''|*[!A-Za-z0-9_-]*) echo "[ksu] invalid EXTRACTKIT_KO_NAME"; exit 2;; esac
case "$APP_ROOT" in /?*) ;; *) echo "[ksu] invalid EXTRACTKIT_APP_ROOT"; exit 2;; esac
case "$REGISTER_ONLY" in 0|1) ;; *) echo "[ksu] invalid EXTRACTKIT_REGISTER_ONLY"; exit 2;; esac
case "$RESOLVE_ONLY" in 0|1) ;; *) echo "[ksu] invalid EXTRACTKIT_RESOLVE_ONLY"; exit 2;; esac
echo "[ksu] invoked-as uid=$(id -u) mgr=$MGR ko=$KON register_only=$REGISTER_ONLY"

WORK=""
cleanup() { [ -n "$WORK" ] && rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

TO=""
command -v timeout >/dev/null 2>&1 && TO=timeout
run_t() {
  _sec=$1
  shift
  [ -n "$TO" ] || return 125
  "$TO" "$_sec" "$@"
}

is_bin() {
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  [ "$(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c46" ]
}

# A runnable candidate is a native ELF with a ksud-like version banner, or a uapi
# banner plus at least one real late-load option. Every exec is bounded by timeout.
ksud_like() {
  _ver=$(run_t 3 "$1" --version 2>&1 | head -n 1)
  printf '%s\n' "$_ver" | grep -qiE 'ksud|kernelsu' && return 0
  printf '%s\n' "$_ver" | grep -qi 'uapi:' || return 1
  run_t 3 "$1" late-load --help 2>&1 | grep -qiE 'kernelsu\.ko|package-name|package-uid|allow-shell|--kmi' || return 1
  return 0
}

# Rank only as a fallback for kernels that refuse to execute /data/app libraries.
# A score of zero (just an ELF containing "late-load") is never a valid ksud.
static_score() {
  _sc=0
  grep -qa 'uapi:' "$1" 2>/dev/null && _sc=$((_sc + 3))
  grep -qa 'KernelSU version' "$1" 2>/dev/null && _sc=$((_sc + 3))
  grep -qa 'kernelsu\.ko' "$1" 2>/dev/null && _sc=$((_sc + 2))
  grep -qa 'already loaded, skip loading ko' "$1" 2>/dev/null && _sc=$((_sc + 2))
  grep -qa -- '--package-name' "$1" 2>/dev/null && _sc=$((_sc + 2))
  grep -qa -- '--allow-shell' "$1" 2>/dev/null && _sc=$((_sc + 1))
  echo "$_sc"
}

WRITE=0
case "$DRYRUN:$PROBE_ONLY" in 0:0) WRITE=1;; esac
if [ "$WRITE" = 1 ]; then
  # mktemp can be unavailable on stripped Android images. Keep it as the
  # first choice, but fall back to an atomic mkdir with a urandom nonce.
  # Never fall back to a predictable name: this directory holds root copies.
  if command -v mktemp >/dev/null 2>&1; then
    WORK=$(mktemp -d /data/local/tmp/extractkit-stage.XXXXXX 2>/dev/null) || WORK=""
  fi
  if [ -z "$WORK" ]; then
    _tok=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
    [ -n "$_tok" ] || { echo "[ksu] cannot generate private work dir nonce"; exit 2; }
    WORK="/data/local/tmp/extractkit-stage.$_tok"
    if ! (umask 077; mkdir "$WORK"); then
      echo "[ksu] cannot create private work dir: $WORK" >&2
      ls -ld /data/local/tmp >&2 2>/dev/null || true
      grep '^Cap' /proc/self/status >&2 2>/dev/null || true
      exit 2
    fi
  fi
  chmod 700 "$WORK" 2>/dev/null || { echo "[ksu] cannot secure private work dir"; exit 2; }
fi

# Resolve package directories exactly: <root>/<install-hash>/<pkg> or <pkg>-<suffix>.
# No basename glob and no caller-supplied path is trusted; hints are deliberately ignored.
KSUD=""
SRC=""
BEST=""
BEST_SCORE=0
BEST_SIZE=0
SCANNED=0
for _parent in "$APP_ROOT"/*/"$MGR" "$APP_ROOT"/*/"$MGR"-*; do
  [ -d "$_parent" ] || continue
  _bn=${_parent%/}
  _bn=${_bn##*/}
  case "$_bn" in "$MGR"|"$MGR"-*) ;; *) continue;; esac
  for _abi in arm64 arm64-v8a; do
    for _f in "$_parent/lib/$_abi"/*.so; do
      [ -f "$_f" ] && [ ! -L "$_f" ] || continue
      is_bin "$_f" || continue
      SCANNED=$((SCANNED + 1))
      _sc=$(static_score "$_f")
      _sz=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
      [ -n "$_sz" ] || _sz=0
      echo "[resolve] cand $_bn/$_abi/${_f##*/} score=$_sc size=$_sz"
      if [ "$_sc" -gt "$BEST_SCORE" ] || { [ "$_sc" -eq "$BEST_SCORE" ] && [ "$_sz" -gt "$BEST_SIZE" ]; }; then
        BEST="$_f"; BEST_SCORE=$_sc; BEST_SIZE=$_sz
      fi
      [ -n "$TO" ] || continue
      if [ "$WRITE" = 1 ]; then
        cp "$_f" "$WORK/probe" 2>/dev/null && chmod 700 "$WORK/probe" 2>/dev/null || continue
        _probe="$WORK/probe"
      else
        _probe="$_f"
      fi
      if ksud_like "$_probe"; then
        SRC="$_f"
        if [ "$WRITE" = 1 ]; then mv -f "$WORK/probe" "$WORK/ksud" 2>/dev/null && KSUD="$WORK/ksud" || KSUD=""; else KSUD="$_probe"; fi
        [ -n "$KSUD" ] && break 2
      fi
      [ "$WRITE" = 1 ] && rm -f "$WORK/probe" 2>/dev/null
    done
  done
done
[ -n "$KSUD" ] && echo "[resolve] cli_ok=1 source=exec"
if [ -z "$KSUD" ] && [ -n "$BEST" ] && [ "$BEST_SCORE" -ge 3 ]; then
  SRC="$BEST"
  if [ "$WRITE" = 1 ]; then
    cp "$BEST" "$WORK/ksud" 2>/dev/null && chmod 700 "$WORK/ksud" 2>/dev/null && KSUD="$WORK/ksud"
  else
    KSUD="$BEST"
  fi
  [ -n "$KSUD" ] && echo "[resolve] cli_ok=static score=$BEST_SCORE"
fi
if [ -z "$KSUD" ]; then
  echo "[ksu] no verified ksud in selected package $MGR (scanned=$SCANNED best_score=$BEST_SCORE)"
  exit 5
fi
echo "[ksu] ksud source=$SRC exec_path=$KSUD"
if [ "$RESOLVE_ONLY" = 1 ]; then
  # For kopatch extraction only. The caller must consume the package-owned SRC,
  # never a writable /data/local/tmp copy. Private WORK is removed on exit.
  echo "[resolve] path=$SRC"
  exit 0
fi

VER=""
[ -n "$TO" ] && VER=$(run_t 3 "$KSUD" --version 2>&1 | head -n 1)
echo "[ksu] ksud version=${VER:-static}"

# Capability detection uses the binary itself; --help is not taken as proof of a flag.
CAP_KMI=0; CAP_AS=0; CAP_PN=0
HELP=""
if [ -n "$TO" ]; then HELP=$(run_t 5 "$KSUD" late-load --help 2>&1); fi
printf '%s\n' "$HELP" | grep -q -- '--kmi' && CAP_KMI=1
printf '%s\n' "$HELP" | grep -q -- '--allow-shell' && CAP_AS=1
printf '%s\n' "$HELP" | grep -q -- '--package-name' && CAP_PN=1
[ "$CAP_KMI" = 1 ] || { grep -qa -- '--kmi' "$KSUD" 2>/dev/null && CAP_KMI=1; }
[ "$CAP_AS" = 1 ] || { grep -qa -- '--allow-shell' "$KSUD" 2>/dev/null && CAP_AS=1; }
[ "$CAP_PN" = 1 ] || { grep -qa -- '--package-name' "$KSUD" 2>/dev/null && CAP_PN=1; }
echo "[ksu] caps package-name=$CAP_PN allow-shell=$CAP_AS kmi=$CAP_KMI"

if [ "$DRYRUN" = 1 ]; then
  echo "[resolve] dryrun=1 nothing written"
  exit 0
fi
if [ "$PROBE_ONLY" = 1 ]; then
  echo "[ksu] probe-only: nothing registered; /data/adb untouched"
  exit 0
fi

# Numeric manager uid is used only as an alternate spelling of the SAME appid.
MUID=""
_env_uid=${EXTRACTKIT_MGR_UID:-}
case "$_env_uid" in ''|*[!0-9]*) ;; *) MUID="$_env_uid";; esac
_stat_uid=$(stat -c %u "/data/data/$MGR" 2>/dev/null)
case "$_stat_uid" in ''|*[!0-9]*) ;; *) MUID="$_stat_uid";; esac
echo "[ksu] target manager=$MGR uid=${MUID:-unknown}"

# Strict parsers. They print the matched value only on exact equality.
appid_confirmed() {
  _line=$(printf '%s\n' "$1" | tr -d '\r' | grep -i 'set manager appid' | tail -n 1)
  [ -n "$_line" ] || return 1
  _ac=$(printf '%s\n' "$_line" | sed 's/.*-> *//; s/^[^:=]*set manager appid[^:=]*[:=]* *//; s/[[:space:]]*$//')
  [ -n "$_ac" ] || return 1
  [ "$_ac" = "$MGR" ] && { printf '%s\n' "$_ac"; return 0; }
  [ -n "$MUID" ] && [ "$_ac" = "$MUID" ] && { printf '%s\n' "$_ac"; return 0; }
  return 1
}
kernel_appid_confirmed() {
  for _pn in package_name manager_package_name manager_appid; do
    _kp="/sys/module/$KON/parameters/$_pn"
    [ -r "$_kp" ] || continue
    _kv=$(tr -d ' \t\r\n' < "$_kp" 2>/dev/null)
    [ -n "$_kv" ] || continue
    [ "$_kv" = "$MGR" ] && { printf '%s\n' "$_kv"; return 0; }
    [ -n "$MUID" ] && [ "$_kv" = "$MUID" ] && { printf '%s\n' "$_kv"; return 0; }
  done
  return 1
}
module_live() { grep -q "^$KON " /proc/modules 2>/dev/null; }

registered() {
  echo "[ksu] manager registered mgr=$MGR appid=$1 evidence=$2"
  echo "[ksu] enforce untouched here; ek_finalize.sh restores and verifies it"
  echo "EK_STAGE_REGISTERED mgr=$MGR appid=$1 evidence=$2"
  exit 0
}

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
[ -n "${EXTRACTKIT_KMI:-}" ] && KMI=$EXTRACTKIT_KMI
echo "[ksu] kernel=$KV kmi=$KMI"

if [ "$REGISTER_ONLY" = 1 ] && ! module_live; then
  echo "[ksu] register-only requested but $KON is not loaded; refusing to load a module from this stage"
  exit 4
fi
if module_live; then
  echo "[ksu] module $KON already live"
  _a=$(kernel_appid_confirmed)
  [ -n "$_a" ] && registered "$_a" kernel_param
fi

# One invocation, bounded. Return 0 proof, 2 module live without proof, 1 no module.
attempt() {
  _out=$(run_t 5 "$KSUD" late-load "$@" 2>&1)
  _rc=$?
  printf '%s\n' "$_out" | tail -n 8 | sed 's/^/[ksu] late-load| /'
  echo "[ksu] late-load flags=[$*] rc=$_rc"
  _n=0
  while [ "$_n" -lt 5 ]; do
    module_live && break
    _n=$((_n + 1))
    sleep 0.2
  done
  module_live || return 1
  _a=$(appid_confirmed "$_out"); _ev=ksud_appid
  if [ -z "$_a" ]; then
    _a=$(kernel_appid_confirmed); _ev=kernel_param
  fi
  if [ -n "$_a" ]; then FOUND_APPID=$_a; FOUND_EV=$_ev; return 0; fi
  echo "[ksu] module live but appid is not confirmed as $MGR/${MUID:-?}; stopping before further attempts"
  return 2
}

# Most specific supported flags first. Stop as soon as the module is live:
# a second load cannot change appid, so an unverified live module ends the ladder.
try_load() {
  if [ "$CAP_PN" = 1 ]; then
    if [ "$CAP_AS" = 1 ] && [ "$CAP_KMI" = 1 ]; then
      attempt --package-name "$MGR" --allow-shell --kmi "$KMI"; TRY=$?
      [ "$TRY" = 1 ] || return "$TRY"
    fi
    if [ "$CAP_AS" = 1 ]; then
      attempt --package-name "$MGR" --allow-shell; TRY=$?
      [ "$TRY" = 1 ] || return "$TRY"
    fi
    if [ "$CAP_KMI" = 1 ]; then
      attempt --package-name "$MGR" --kmi "$KMI"; TRY=$?
      [ "$TRY" = 1 ] || return "$TRY"
    fi
    attempt --package-name "$MGR"; return $?
  fi
  if [ "$CAP_AS" = 1 ] && [ "$CAP_KMI" = 1 ]; then
    attempt --allow-shell --kmi "$KMI"; TRY=$?
    [ "$TRY" = 1 ] || return "$TRY"
  fi
  if [ "$CAP_AS" = 1 ]; then
    attempt --allow-shell; TRY=$?
    [ "$TRY" = 1 ] || return "$TRY"
  fi
  if [ "$CAP_KMI" = 1 ]; then
    attempt --kmi "$KMI"; TRY=$?
    [ "$TRY" = 1 ] || return "$TRY"
  fi
  attempt; return $?
}

if module_live; then
  # First ask this selected ksud to bind the manager WITHOUT a reload.
  try_load; _r=$?
  [ "$_r" = 0 ] && [ -n "${FOUND_APPID:-}" ] && registered "$FOUND_APPID" "$FOUND_EV"
  if module_live; then
    echo "[ksu] live module not bound by flags; unloading once via the same ksud"
    _uout=$(run_t 5 "$KSUD" unload 2>&1); _urc=$?
    printf '%s\n' "$_uout" | tail -n 6 | sed 's/^/[ksu] unload| /'
    echo "[ksu] unload rc=$_urc"
    if module_live || [ "$_urc" != 0 ]; then
      echo "[ksu] target module is live and could not be replaced; registration not verified"
      exit 4
    fi
  fi
fi

# Fresh load through the chosen manager ksud. module_live alone is never success.
try_load; _r=$?
if [ "$_r" = 0 ] && [ -n "${FOUND_APPID:-}" ]; then
  case "${FOUND_EV:-}" in ksud_appid|kernel_param) registered "$FOUND_APPID" "$FOUND_EV";; esac
fi
if module_live; then
  echo "[ksu] module is live but manager $MGR is NOT verified (rc=$_r)"
  exit 4
fi
echo "[ksu] late-load did not load $KON (rc=$_r); manager $MGR not registered"
exit 3
