"""Verify or rebuild upstream/VENDOR.sha256 (content pin for the vendored upstream trees).

upstream/ holds read-only snapshots of the chains' upstream repositories so that every
payload source and every harness script in app/src/main/assets has a readable, editable
counterpart on disk. None of those trees came with .git, so the snapshot is pinned by
content instead of by commit: VENDOR.sha256 lists sha256 of every vendored file, paths
relative to the repository root.

Covered: everything under upstream/ except the three files this repository authors --
upstream/README.md, upstream/VENDOR.sha256 and upstream/<tree>/VENDOR.md. Default is
verify-only; --write rewrites the list.
"""
import argparse
import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
UPSTREAM = ROOT / "upstream"
LIST = UPSTREAM / "VENDOR.sha256"


def authored(rel):
    return rel in ("upstream/README.md", "upstream/VENDOR.sha256") or (rel.startswith("upstream/") and rel.count("/") == 2 and rel.endswith("/VENDOR.md"))


def build_rows():
    rows = []
    for p in sorted(UPSTREAM.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        if authored(rel):
            continue
        rows.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {rel}")
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="rewrite VENDOR.sha256 (default: verify only)")
    args = ap.parse_args()

    rows = build_rows()
    if args.write:
        LIST.write_bytes((chr(10).join(rows) + chr(10)).encode("utf-8"))
        print(f"[vendor] wrote upstream/VENDOR.sha256: {len(rows)} rows")
        return 0

    text = LIST.read_text(encoding="utf-8")
    bad = []
    for line in text.splitlines():
        h, _, rel = line.partition("  ")
        f = ROOT / rel
        if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != h:
            bad.append(rel)
    listed = set(line.partition("  ")[2] for line in text.splitlines())
    on_disk = set(row.partition("  ")[2] for row in rows)
    if bad or listed != on_disk:
        print(f"[fail] bad_hash={len(bad)} missing_on_disk={sorted(listed - on_disk)} untracked={sorted(on_disk - listed)}")
        return 1
    print(f"[ok] {len(rows)} vendored files verified against upstream/VENDOR.sha256")
    return 0


if __name__ == "__main__":
    sys.exit(main())
