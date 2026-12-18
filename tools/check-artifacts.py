#!/usr/bin/env python3
"""核对出厂原生资产是否还是指纹基线的那个字节。

为什么需要它：payload 目录里 10 个可执行文件没有一个是本仓库能重建的（上游源码不在、或与
随包字节不同代），App 靠 sha256 决定推不推、链靠字节决定打不打补丁。字节一漂，症状是
「payload 推不上去」或「真机上绑到错地址」，而不是一眼可见的编译错误。

用法：
  python tools/check-artifacts.py           核对，任何一项不符就 exit 1
  python tools/check-artifacts.py --write   重写 size/sha256（改完资产后跑，再跑 gen-sums.py）

required/forbidden 字面量是人工研判的不变量，脚本只核对，--write 不会生成也不会删。
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "app" / "src" / "main" / "assets"
FP = ROOT / "payload" / "artifacts" / "fingerprint.json"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    write = "--write" in sys.argv
    data = json.loads(FP.read_text(encoding="utf-8"))
    bad = 0
    for a in data["artifacts"]:
        p = ASSETS / a["path"]
        if not p.is_file():
            print(f"[miss] {a['path']}")
            bad += 1
            continue
        raw = p.read_bytes()
        dig = sha256_of(p)
        if write:
            a["size"], a["sha256"] = len(raw), dig
            continue
        notes = []
        if len(raw) != a["size"]:
            notes.append(f"size {len(raw)} != {a['size']}")
        if not dig.startswith(a["sha256"]):
            notes.append(f"sha256 {dig[:12]} != {a['sha256'][:12]}")
        for lit in a.get("required", []):
            if lit.encode() not in raw:
                notes.append(f"missing required literal {lit!r}")
        for lit in a.get("forbidden", []):
            if lit.encode() in raw:
                notes.append(f"contains forbidden literal {lit!r}")
        if notes:
            print(f"[fail] {a['path']}: " + "; ".join(notes))
            bad += 1
        else:
            print(f"[ok]   {a['path']}  {a['size']} B  {a['sha256'][:12]}  ({a['reproducible']})")
    if write:
        fp = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        FP.write_text(fp, encoding="utf-8")
        print(f"[write] {FP.relative_to(ROOT)}  {len(data['artifacts'])} 条")
        return 0
    if bad:
        print(f"\n[fail] {bad}/{len(data['artifacts'])} 项与基线不符")
        return 1
    print(f"\n[ok] {len(data['artifacts'])} 项全部与基线一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())