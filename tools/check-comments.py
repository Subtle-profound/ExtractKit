"""Kotlin 块注释会嵌套：注释里出现 `/*` 必须再配一个 `*/`。

逐字符扫描，正确处理：嵌套注释、行注释、转义引号、字符字面量、
三引号 raw 字符串（其中 /* */ 不参与注释配对）。
"""
import glob
import pathlib
import sys


def scan(text):
    depth = 0
    i = 0
    n = len(text)
    Q3 = chr(34) * 3
    QUOTE = chr(34)
    APOS = chr(39)
    BACK = chr(92)
    NL = chr(10)
    while i < n:
        if text.startswith(Q3, i):
            j = text.find(Q3, i + 3)
            i = n if j < 0 else j + 3
            continue
        if text.startswith("//", i):
            j = text.find(NL, i)
            i = n if j < 0 else j + 1
            continue
        if depth == 0 and text[i] == APOS:
            j = i + 1
            if j < n and text[j] == BACK:
                j += 2
            else:
                j += 1
            if j < n and text[j] == APOS:
                i = j + 1
                continue
        if text.startswith("/*", i):
            depth += 1
            i += 2
            continue
        if depth and text.startswith("*/", i):
            depth -= 1
            i += 2
            continue
        if text[i] == QUOTE:
            j = i + 1
            while j < n and text[j] != QUOTE:
                j += 2 if text[j] == BACK else 1
            i = min(j + 1, n)
            continue
        i += 1
    return depth


def scan_file(path):
    return scan(pathlib.Path(path).read_text(encoding="utf-8"))


def main():
    bad = 0
    for f in sorted(glob.glob("app/src/**/*.kt", recursive=True)):
        d = scan_file(f)
        if d:
            print(f"UNCLOSED {f} depth={d}")
            bad += 1
    print("comment-nesting OK" if not bad else f"{bad} files with unclosed block comments")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())