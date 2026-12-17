"""校验/重建 assets/SHA256SUMS.txt（权威清单）。

权威清单位于 assets/SHA256SUMS.txt，覆盖整个 assets/ 目录（路径相对于 assets），
PayloadCatalogTest 逐条校验它。assets/payload/SHA256SUMS.txt 是历史副本，
必须与权威清单逐字节一致。

默认只校验（--write 才重写）：逐条核对哈希、覆盖磁盘文件、两份清单一致性。
"""
import argparse
import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASSETS = ROOT / "app/src/main/assets"
AUTHORITATIVE = ASSETS / "SHA256SUMS.txt"
HISTORICAL = ASSETS / "payload/SHA256SUMS.txt"


def build_rows():
    rows = []
    for p in sorted(ASSETS.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS.txt" or p.name == "index.txt":
            continue
        rel = p.relative_to(ASSETS).as_posix()
        rows.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {rel}")
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="重写两份清单（默认只校验）")
    args = ap.parse_args()

    rows = build_rows()
    expected = (chr(10).join(rows) + chr(10)).encode("utf-8")
    if args.write:
        AUTHORITATIVE.write_bytes(expected)
        HISTORICAL.write_bytes(expected)
        print(f"[sums] wrote {AUTHORITATIVE.relative_to(ROOT).as_posix()} and historical copy: {len(rows)} rows")
        return 0

    bad = []
    text = AUTHORITATIVE.read_text(encoding="utf-8")
    for line in text.splitlines():
        h, _, rel = line.partition("  ")
        f = ASSETS / rel
        if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != h:
            bad.append(rel)
    listed = set(line.partition("  ")[2] for line in text.splitlines())
    on_disk = set(row.partition("  ")[2] for row in rows)
    copy_ok = HISTORICAL.is_file() and HISTORICAL.read_bytes() == AUTHORITATIVE.read_bytes()
    if bad or listed != on_disk or not copy_ok:
        print(f"[fail] bad_hash={len(bad)} missing={sorted(listed - on_disk)} extra={sorted(on_disk - listed)} copy_identical={copy_ok}")
        return 1
    print(f"[ok] {len(rows)} rows verified; both SHA256SUMS.txt identical")
    return 0


if __name__ == "__main__":
    sys.exit(main())
