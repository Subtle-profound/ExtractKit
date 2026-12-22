#!/usr/bin/env python3
"""9.716: 按「所有管理器 ko 的 UND 并集 + loader 锚点」生成超集符号表。
每张表名字列固定为 434 个并集符号，地址取该表内核的 kallsyms；
缺的符号直接不写（validator 只要求 symbol_count == 实际行数）。
ksg 保持全量（ek-loader anchor 反汇编需要全符号），不在此脚本内改动。
用法: gen-full-syms.py [--apply]   默认只 preview 到 analysis/full-syms/out/。
"""
import glob,gzip,hashlib,os,re,sys
from pathlib import Path
ROOT=Path("D:/deepseek work")
ASSETS=ROOT/"extract-kit/app/src/main/assets"
KALL=ROOT/"analysis/boot-kallsyms"
PKG=ASSETS/"payload/ek99491tracefs"
KSD=ASSETS/"payload/ksyms"
KSG=ASSETS/"symlib/kallsyms"
OUT=ROOT/"analysis/full-syms/out"
UNION=sorted(set((ROOT/"analysis/full-syms/und_all.txt").read_text().split()))
US=set(UNION)
APPLY="--apply" in sys.argv
RELS={"6.6.118-android15-8-g554929766a0d-abogki544555896-4k":"6.6.118-android15-8-g554929766a0d-abogki544555896-4k--lz4"}

def parse(path):
    sm={}
    for line in open(path,encoding="utf8",errors="replace"):
        p=line.split()
        if len(p)<3: continue
        n=p[2]
        if n not in US: continue
        try: sm[n]=int(p[0],16)
        except ValueError: pass
    return sm

def parse_ksg(path):
    sm={}
    d=gzip.decompress(Path(path).read_bytes()).decode("utf8")
    for line in d.splitlines():
        p=line.split()
        if len(p)>=2 and p[0] in US:
            try: sm[p[0]]=int(p[1],16)
            except ValueError: pass
    return sm

def syms_text(sm,rel):
    rows=sorted(sm.items(),key=lambda kv:(kv[1],kv[0]))
    lines=["# format: 1","# kernel_release: "+rel,"# symbol_count: "+str(len(rows)),
           "# note: full UND-union superset; ko_patch adds the boot slide"]
    lines += [n+" 0x"+format(a,"x") for n,a in rows]
    return "\n".join(lines)+"\n"

def ksyms_text(sm,rel):
    rows=sorted(sm.items(),key=lambda kv:(kv[1],kv[0]))
    lines=["# release="+rel,"# names="+str(len(rows))+"/"+str(len(rows))]
    lines += [n+" 0x"+format(a,"x") for n,a in rows]
    return "\n".join(lines)+"\n"

# token -> kallsyms 源（优先无 -- 后缀；g5549 用 --lz4；g19a 用旧 ksg）
tokpaths={}
for p in KALL.glob("*.txt"):
    m=re.search(r"g[0-9a-f]{12}",p.name)
    if not m: continue
    t=m.group(0)
    cur=tokpaths.get(t)
    if cur is None or ("--" not in p.name and "--" in cur.name):
        tokpaths[t]=p
def src_for(tok):
    p=tokpaths.get(tok)
    return ("kall",p) if p else (("ksg",KSG/(tok+".ksg")) if (KSG/(tok+".ksg")).is_file() else (None,None))

def write(dst,text):
    if APPLY: dst.write_bytes(text.encode("utf8"))
    else: (OUT/dst.name).write_bytes(text.encode("utf8"))

def report(tag,rel,sm,dst):
    b=(dst.read_bytes() if APPLY else (OUT/dst.name).read_bytes())
    print("%-9s rel=%-56s syms=%3d/%d bytes=%6d sha=%s"%(tag,rel[:56],len(sm),len(UNION),len(b),hashlib.sha256(b).hexdigest()[:16]))

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    # runtime calibration reads this name list to emit the same 434-symbol superset
    (ASSETS/"symlib/UND_UNION.txt").write_text("\n".join(UNION)+"\n", encoding="utf8")
    n=0
    # 99491 syms.txt
    for p in sorted(PKG.glob("ek99491tracefs_syms*.txt")):
        L=p.read_text(encoding="utf8",errors="replace").splitlines()
        rel=L[1].split(":",1)[1].strip() if len(L)>1 and "kernel_release" in L[1] else ""
        if not rel:
            print("skip(no rel)",p.name); continue
        m=re.search(r"g[0-9a-f]{12}",rel)
        tok=m.group(0) if m else ""
        kind,src=src_for(tok)
        sm=parse(src) if kind=="kall" else (parse_ksg(src) if kind=="ksg" else {})
        if not sm:
            print("skip(no kall)",p.name,rel); continue
        write(p,syms_text(sm,rel)); report("SYMS",rel,sm,p); n+=1
    # ek-*.ksyms (53361)
    for p in sorted(KSD.glob("ek-*.ksyms")):
        tok=p.name[3:-6]
        kind,src=src_for(tok)
        if not kind:
            print("skip(no kall ksyms)",tok); continue
        sm=parse(src) if kind=="kall" else parse_ksg(src)
        # release 取 ksyms 原 header
        L=p.read_text(encoding="utf8",errors="replace").splitlines()
        rel=L[0].split("=",1)[1] if L and L[0].startswith("# release=") else tok
        write(p,ksyms_text(sm,rel)); report("KSYMS",rel,sm,p); n+=1
    print("APPLY" if APPLY else "PREVIEW","generated",n,"UNION",len(UNION))
    return 0

if __name__=="__main__": sys.exit(main())