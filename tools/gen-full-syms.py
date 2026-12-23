#!/usr/bin/env python3
"""9.737: 全量内核符号表生成器。

输入：analysis/boot-kallsyms/*.txt（从官方 boot 镜像的 kallsyms 完整读取）。
输出：
  * payload/ksyms/ek-g<token>.ksyms  —— 该内核完整符号表（name 0xaddr），供 ek-loader 与 sigclear。
  * app/src/test/resources/kallsyms/<token>.ksg —— 同一份全表的 gzip，仅作单元测试对账基准，不进 APK。
  * payload/ek99491tracefs/ek99491tracefs_syms*.txt —— 仅 99491 模板所需的 434 个 UND 超集，保持不变。
g19a495a97bff 没有对应 boot 副本，由已有全量 g19a495a97bff.ksg 解压重编，其余 30 个 token 全部从 boot 全表生成。
用法: gen-full-syms.py [--apply]（默认仅预览到 analysis/full-syms/out/）。
"""
import gzip, hashlib, os, re, sys
from pathlib import Path
ROOT = Path("D:/deepseek work")
ASSETS = ROOT / "extract-kit/app/src/main/assets"
KALL = ROOT / "analysis/boot-kallsyms"
PKG = ASSETS / "payload/ek99491tracefs"
KSD = ASSETS / "payload/ksyms"
KSG = ROOT / "extract-kit/app/src/test/resources/kallsyms"
OUT = ROOT / "analysis/full-syms/out"
UNION = sorted(set((ROOT / "analysis/full-syms/und_all.txt").read_text().split()))
US = set(UNION)
APPLY = "--apply" in sys.argv

def tok_of(text):
    m = re.search(r"g[0-9a-f]{12}", text)
    if m: return m.group(0)
    if "maybe-dirty" in text: return "g3cb4124251e1"
    return ""

def parse_union(path):
    sm = {}
    for line in open(path, encoding="utf8", errors="replace"):
        p = line.split()
        if len(p) < 3: continue
        n = p[2]
        if n not in US or n in sm: continue
        try: sm[n] = int(p[0], 16)
        except ValueError: pass
    return sm

def parse_all(path):
    sm = {}
    for line in open(path, encoding="utf8", errors="replace"):
        p = line.split()
        if len(p) < 3: continue
        n = p[2]
        try: sm[n] = int(p[0], 16)
        except ValueError: pass
    return sm

def parse_ksg_all(path):
    sm = {}
    d = gzip.decompress(Path(path).read_bytes()).decode("utf8")
    for line in d.splitlines():
        p = line.split()
        if len(p) >= 2:
            try: sm[p[0]] = int(p[1], 16)
            except ValueError: pass
    return sm

def syms_text(sm, rel):
    rows = sorted(sm.items(), key=lambda kv: (kv[1], kv[0]))
    lines = ["# format: 1", "# kernel_release: " + rel, "# symbol_count: " + str(len(rows)),
             "# note: full UND-union superset; ko_patch adds the boot slide"]
    lines += [n + " 0x" + format(a, "x") for n, a in rows]
    return "\n".join(lines) + "\n"

def ksyms_text(sm, rel):
    rows = sorted(sm.items(), key=lambda kv: (kv[1], kv[0]))
    lines = ["# release=" + rel, "# names=" + str(len(rows)) + "/" + str(len(rows))]
    lines += [n + " 0x" + format(a, "x") for n, a in rows]
    return "\n".join(lines) + "\n"

# token -> boot kallsyms 文本（同名取不带 -- 后缀者）
tokpaths = {}
for p in KALL.glob("*.txt"):
    t = tok_of(p.name)
    if not t: continue
    cur = tokpaths.get(t)
    if cur is None or ("--" not in p.name and "--" in cur.name): tokpaths[t] = p

def src_for(tok):
    p = tokpaths.get(tok)
    if p: return ("kall", p)
    old = KSG / (tok + ".ksg")
    return ("ksg", old) if old.is_file() else (None, None)

def put_bytes(dst, b):
    target = dst if APPLY else OUT / dst.name
    target.write_bytes(b)
    return target

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (ASSETS / "symlib/UND_UNION.txt").write_text("\n".join(UNION) + "\n", encoding="utf8")
    # 1) 99491 模板的 434-symbol 超集：保持原语义，只做 token 别名修正。
    n = 0
    for p in sorted(PKG.glob("ek99491tracefs_syms*.txt")):
        L = p.read_text(encoding="utf8", errors="replace").splitlines()
        rel = L[1].split(":", 1)[1].strip() if len(L) > 1 and "kernel_release" in L[1] else ""
        if not rel:
            print("skip(no rel)", p.name); continue
        tok = tok_of(rel)
        kind, src = src_for(tok)
        sm = parse_union(src) if kind == "kall" else (
             {k: v for k, v in parse_ksg_all(src).items() if k in US} if kind == "ksg" else {})
        if not sm:
            print("skip(no kall)", p.name, rel); continue
        b = syms_text(sm, rel).encode("utf8")
        put_bytes(p, b); n += 1
        print("SYMS  rel=%-58s syms=%d bytes=%d sha=%s" % (rel[:58], len(sm), len(b), hashlib.sha256(b).hexdigest()[:16]))
    # 2) 测试用完整 ksg：每个 boot token 全量；g19a 从旧全量 ksg 重编。只写 test/resources，绝不进 APK 资产。
    ksg_tokens = sorted(set(tokpaths) | {p.stem for p in KSG.glob("*.ksg")})
    for tok in ksg_tokens:
        kind, src = src_for(tok)
        if not kind:
            print("skip(no source)", tok); continue
        sm = parse_all(src) if kind == "kall" else parse_ksg_all(src)
        if not sm:
            print("skip(empty)", tok); continue
        rows = sorted(sm.items(), key=lambda kv: (kv[1], kv[0]))
        raw = ("\n".join(n + " 0x" + format(a, "x") for n, a in rows) + "\n").encode("utf8")
        b = gzip.compress(raw, compresslevel=9, mtime=0)
        put_bytes(KSG / (tok + ".ksg"), b)
        print("KSG   token=%s source=%s syms=%d bytes=%d sha=%s" % (tok, kind, len(sm), len(b), hashlib.sha256(b).hexdigest()[:16]))
    # 3) ek-g*.ksyms：全部改成完整全表，不再截成 434。新 token 也在此创建。
    target_tokens = sorted(set(tokpaths) | {p.name[3:-6] for p in KSD.glob("ek-*.ksyms")})
    for tok in target_tokens:
        kind, src = src_for(tok)
        if not kind:
            print("skip(no kall ksyms)", tok); continue
        sm = parse_all(src) if kind == "kall" else parse_ksg_all(src)
        if not sm:
            print("skip(empty ksyms)", tok); continue
        dst = KSD / ("ek-" + tok + ".ksyms")
        rel = ""
        if dst.is_file():
            L = dst.read_text(encoding="utf8", errors="replace").splitlines()
            if L and L[0].startswith("# release="): rel = L[0].split("=", 1)[1]
        if not rel: rel = src.stem
        b = ksyms_text(sm, rel).encode("utf8")
        put_bytes(dst, b); n += 1
        print("KSYMS token=%s rel=%-48s syms=%d bytes=%d sha=%s" % (tok, rel[:48], len(sm), len(b), hashlib.sha256(b).hexdigest()[:16]))
    print("APPLY" if APPLY else "PREVIEW", "generated", n, "full KSG", len(ksg_tokens), "ksyms", len(target_tokens), "UNION", len(UNION))
    return 0

if __name__ == "__main__": sys.exit(main())
