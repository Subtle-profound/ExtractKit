#!/bin/sh
# Verify the local build dependencies against deps.lock.
#
#   scripts/fetch-deps.sh [--verify-only|--local|--public]
#
# This repository uses user-supplied Shizuku jars; the script never downloads
# anything.  It resolves each `path` relative to APP_DEPS (or DEPS), checks the
# file exists and matches the SHA-256 in deps.lock, and reports the result.
#
# Exit codes (same contract as the app build):
#   0  all required dependencies present and verified
#   1  hash mismatch, unreadable file, or deps.lock parse failure
#   2  a required dependency is missing or not redistributable in --public mode
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LOCK=${DEPS_LOCK:-$ROOT/deps.lock}
DEPS=${APP_DEPS:-${DEPS:-$HOME/.local/share/android-cve-env/cve98260-app}}

MODE=verify
case "${1:-}" in
    ""|--verify-only)
        ;;
    --local)
        MODE=local
        ;;
    --public)
        MODE=public
        ;;
    -h|--help)
        echo "usage: $0 [--verify-only|--local|--public]"
        exit 0
        ;;
    *)
        echo "usage: $0 [--verify-only|--local|--public]" >&2
        exit 1
        ;;
esac

command -v python3 >/dev/null 2>&1 || { echo "python3 not found" >&2; exit 1; }
[ -r "$LOCK" ] || { echo "deps.lock missing: $LOCK" >&2; exit 1; }

python3 - "$LOCK" "$DEPS" "$MODE" <<'PY'
import hashlib
import os
import sys
import tomllib

lock_path, deps_dir, mode = sys.argv[1], sys.argv[2], sys.argv[3]

try:
    with open(lock_path, "rb") as fh:
        lock = tomllib.load(fh)
except (OSError, tomllib.TOMLDecodeError) as exc:
    print("error: cannot read %s: %s" % (lock_path, exc), file=sys.stderr)
    raise SystemExit(1)

deps = lock.get("dependency", [])
if not deps:
    print("error: no [[dependency]] entries in %s" % lock_path, file=sys.stderr)
    raise SystemExit(1)

missing = 0
bad = 0
for dep in deps:
    name = dep.get("name", "<unnamed>")
    required = bool(dep.get("required", False))
    kind = dep.get("kind", "")

    if mode == "public" and required and dep.get("redistributable") is False:
        print("skip %-16s not redistributable in public mode" % name)
        missing += 1
        continue

    if kind == "user-supplied":
        path = dep.get("path")
        if not path:
            print("error: %s: user-supplied dependency has no path" % name,
                  file=sys.stderr)
            bad += 1
            continue
        if not os.path.isabs(path):
            path = os.path.join(deps_dir, path)
    else:
        # This repository has no downloadable dependencies.
        print("error: %s: unsupported kind %r" % (name, kind), file=sys.stderr)
        bad += 1
        continue

    try:
        with open(path, "rb") as fh:
            actual = hashlib.sha256(fh.read()).hexdigest()
    except OSError as exc:
        if required:
            print("missing %-14s %s (%s)" % (name, path, exc))
            missing += 1
        else:
            print("warn %-17s unavailable: %s" % (name, path))
        continue

    expected = dep.get("sha256", "")
    if actual != expected:
        print("error: %s: sha256 mismatch\n  path:     %s\n  expected: %s\n  actual:   %s"
              % (name, path, expected, actual), file=sys.stderr)
        bad += 1
    else:
        print("ok %-19s %s" % (name, actual))

if bad:
    raise SystemExit(1)
if missing:
    print("APK skipped: required dependency unavailable", file=sys.stderr)
    raise SystemExit(2)
print("all required dependencies verified")
PY
