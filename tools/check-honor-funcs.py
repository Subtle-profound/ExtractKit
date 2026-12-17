"""检查 honor 链静态函数与参考 funcs.txt 的对应关系。

honor 链已从当前源码移除（chain_honor.c 不存在），参考二进制在仓库外。
缺任一依赖时打印 [skip] 并 exit 0，避免 CI 误报硬失败。
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(ROOT, "..", "rev5x", "funcs.txt")
C = os.path.join(ROOT, "payload", "src", "chain_honor.c")


def main():
    if not os.path.isfile(FUNCS) or not os.path.isfile(C):
        print("[skip] honor 链已移除或参考 funcs.txt 不在仓库外；无需比对")
        return 0
    ref = set()
    with open(FUNCS, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            m = re.match(r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+FUNC\s+\S+\s+\S+\s+\d+\s+(\S+)", ln)
            if m:
                ref.add(m.group(3))
    src = open(C, encoding="utf-8", errors="replace").read()
    defs = re.findall(r"^static\s+[A-Za-z_][\w \*]*?\b([a-z_][a-z0-9_]*)\s*\(", src, re.M)
    names = sorted(set(defs))
    ours = []
    matched = []
    for n in names:
        (matched if n in ref else ours).append(n)
    print("static funcs:", len(names), "in ref funcs.txt:", len(matched), "not-in-ref:", len(ours))
    for n in ours:
        print("  OURS:", n)
    return 0


if __name__ == "__main__":
    sys.exit(main())