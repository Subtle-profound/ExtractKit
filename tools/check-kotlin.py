"""校验 Kotlin 源码的括号配对（花括号/圆括号/方括号）。

先按 Kotlin 词法剥离：三引号 raw 字符串、行注释、嵌套块注释、
普通字符串（含转义）、字符字面量，再统计括号，避免误报 $ 插值。
"""
import pathlib
import sys


def strip(src):
    out = []
    i = 0
    n = len(src)
    Q3 = chr(34) * 3
    QUOTE = chr(34)
    APOS = chr(39)
    BACK = chr(92)
    NL = chr(10)
    while i < n:
        if src.startswith(Q3, i):
            j = src.find(Q3, i + 3)
            i = n if j < 0 else j + 3
            out.append(chr(32))
            continue
        if src.startswith("//", i):
            j = src.find(NL, i)
            i = n if j < 0 else j + 1
            out.append(NL)
            continue
        if src.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth:
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if src[i] == APOS:
            j = i + 1
            if j < n and src[j] == BACK:
                j += 2
            else:
                j += 1
            if j < n and src[j] == APOS:
                i = j + 1
                out.append(chr(32))
                continue
        if src[i] == QUOTE:
            j = i + 1
            while j < n and src[j] != QUOTE:
                j += 2 if src[j] == BACK else 1
            i = min(j + 1, n)
            out.append(chr(32))
            continue
        out.append(src[i])
        i += 1
    return "".join(out)


def main():
    ok = True
    root = pathlib.Path("app/src/main/kotlin")
    for f in sorted(root.rglob("*.kt")):
        t = strip(f.read_text(encoding="utf-8"))
        for a, b in [("{", "}"), ("(", ")"), ("[", "]")]:
            na, nb = t.count(a), t.count(b)
            if na != nb:
                print("UNBALANCED", f.as_posix(), (a, b), na, nb)
                ok = False
    print("BALANCE OK" if ok else "BALANCE FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())