#!/system/bin/sh
# EK-98260 日志协议 helper（仅日志/步骤/失败出口，不装载任何模块）。
set -u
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
