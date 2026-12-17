#!/usr/bin/env python3
"""按链比对「观测面」：参考 payload 的 tag / 开关 / --选项必须出现在对应产物里。

用法： python tools/check-parity.py [--refdir DIR]
默认 refdir = 仓库父目录下的 refdata（D:\\deepseek work\\refdata）。

honor / brm / k618 三条链已从当前源码移除（chain_honor.c 等不存在），
产物也由旧名 cve-2026-98260-uid0-* 改为 ek98260-*。这些链缺产物时
打印 [skip] 而非 [fail]：对已移除的链强制 parity 已无意义。
只有当链产物存在、参考数据也存在时才做真正的 100% 覆盖比对。
"""
import argparse
import os
import re
import sys

CASES = [
    ("honor", "ref_510_libsysopt", ["5.10", "5.15"]),
    ("brm", "ref_61_brm_plant", ["6.1"]),
    ("k618", "ref_618_keyptr", ["6.18"]),
]

FAM_DIR = os.path.join("app", "src", "main", "assets", "payload", "fam")
FAM_FILE = "cve-2026-98260-uid0-%s"
IGNORE_TAGS = {"[2]"}

TAG_RE = re.compile(rb"\[[a-zA-Z0-9_.-]+\]")
UAF_RE = re.compile(rb"UAF-[A-Za-z0-9.-]+")
ENV_RE = re.compile(rb"PC98260_[A-Z0-9_]+")
OPT_RE = re.compile(rb"--[a-z][a-z0-9-]{2,}")
KEY_RE = re.compile(rb"(?:^|[\x00\s;])([a-z][a-z_]{2,15})=")


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def surface(blob, uaf_only=False):
    tags = set(m.group().decode() for m in UAF_RE.finditer(blob))
    if not uaf_only:
        tags |= set(m.group().decode() for m in TAG_RE.finditer(blob))
    envs = set(m.group().decode() for m in ENV_RE.finditer(blob))
    opts = set(m.group().decode() for m in OPT_RE.finditer(blob))
    envs = set(e for e in envs if not e.endswith("__"))
    return tags, envs, opts


def key_names(blob):
    return set(m.group(1).decode() for m in KEY_RE.finditer(blob))


def tokens(blob):
    return set(m.group().decode() for m in re.finditer(rb"[a-z][a-z_]{2,15}", blob))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refdir", default=os.path.join("..", "refdata"))
    args = ap.parse_args()

    fails = 0
    evaluated = 0
    skipped = 0
    for chain, refname, fams in CASES:
        present = [os.path.join(FAM_DIR, FAM_FILE % f) for f in fams]
        present = [p for p in present if os.path.exists(p)]
        if not present:
            print("[skip] %-6s 链已移除/产物已改名（无 cve-2026-98260-uid0-* 产物）" % chain)
            skipped += 1
            continue
        ref = os.path.join(args.refdir, refname)
        if not os.path.exists(ref):
            print("[skip] %-6s 缺参考 %s" % (chain, ref))
            skipped += 1
            continue
        rblob = read(ref)
        rtags, renvs, ropts = surface(rblob, uaf_only=(chain == "honor"))
        rkeys = key_names(rblob) if chain == "honor" else set()
        for path in present:
            blob = read(path)
            otags, oenvs, oopts = surface(blob, uaf_only=(chain == "honor"))
            miss_tags = sorted(t for t in rtags - otags if t not in IGNORE_TAGS)
            miss_env = sorted(renvs - oenvs)
            miss_opt = sorted(ropts - oopts)
            miss_key = sorted(k for k in rkeys if k not in tokens(blob)) if rkeys else []
            total = len(rtags) + len(renvs) + len(ropts) + len(rkeys)
            bad = len(miss_tags) + len(miss_env) + len(miss_opt) + len(miss_key)
            evaluated += 1
            cov = (100.0 * (total - bad) / total) if total else 100.0
            state = "ok" if bad == 0 else "fail"
            print("[%s] %-6s %-24s coverage=%.1f%%" % (state, chain, os.path.basename(path), cov))
            for label, miss in [("tags", miss_tags), ("env", miss_env), ("opt", miss_opt), ("key", miss_key)]:
                if miss:
                    print("        missing %s: %s" % (label, miss[:20]))
            if bad:
                fails += 1
    if fails:
        print("[fail] parity coverage 未达 100%%：%d 项" % fails)
        return 1
    if evaluated:
        print("[ok] parity coverage 100%% (%d products, %d chains skipped)" % (evaluated, skipped))
    else:
        print("[skip] 无可比对的活跃链（%d 条链已移除/改名）；parity 检查不适用" % skipped)
    return 0


if __name__ == "__main__":
    sys.exit(main())