"""检查 honor 链日志格式串与参考二进制的对应关系。

缺 chain_honor.c 或仓库外参考二进制时打印 [skip] 并 exit 0。
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "..", "rev5x", "bin", "libsysopt.so")
C = os.path.join(ROOT, "payload", "src", "chain_honor.c")
ALLOW = os.path.join(ROOT, "tools", "honor-parity-allow.txt")


def main():
    if not os.path.isfile(BIN) or not os.path.isfile(C) or not os.path.isfile(ALLOW):
        print("[skip] honor 链已移除或参考二进制/白名单不在仓库内；无需比对")
        return 0
    blob = open(BIN, "rb").read()
    src = open(C, encoding="utf-8", errors="replace").read()
    allow = set()
    with open(ALLOW, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.rstrip("\n")
            if ln and not ln.startswith("#"):
                allow.add(ln)
    pats = re.findall(r"(?:logf|printf|puts|fprintf|flog)\(\s*\"([^\"]*)\"", src)
    ok = 0
    missing = []
    used = set()
    for p in sorted(set(pats)):
        probe = p.replace("\\n", "").replace("\\t", "").rstrip()
        if probe and probe.encode() in blob:
            ok += 1
            continue
        if probe in allow:
            used.add(probe)
            continue
        missing.append(p)
    print("format strings:", len(set(pats)), "in-reference:", ok, "allowlisted:", len(used), "missing:", len(missing))
    for m in missing:
        print("  MISSING:", m)
    for a in sorted(allow - used):
        print("  STALE-ALLOW:", a)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())