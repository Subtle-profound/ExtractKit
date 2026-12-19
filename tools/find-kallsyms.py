#!/usr/bin/env python3
"""find-kallsyms.py - 从 raw arm64 Image 还原 kallsyms（不需要 root、不需要 vmlinux）。

已用真实镜像验证：对 6.6.118-android15-8-g554929766a0d（AAK-AN00 那份 boot.img）
解出的 do_timer_create / selinux_state / root_user / init_* 与源码常量逐位一致。

格式（scripts/kallsyms.c，6.4+ BASE_RELATIVE）:

    kallsyms_num_syms     u32
    kallsyms_names        每条：uleb128(len) + len 个 token（首个 token 是类型字符 T/t/…）
    kallsyms_markers      (N+255)/256 个 u32：每第 256 个符号在 names 里的偏移
    kallsyms_token_table  256 个 NUL 结尾字符串
    kallsyms_token_index  256 个 u16：每个 token 在 table 内的偏移
    kallsyms_offsets      N 个 u32（相对 relative_base；>=0x80000000 为负）
    kallsyms_relative_base u64

锚点用 markers（唯一一个从 0 起、步长稳定的升序 u32 数组），比按 relative_base
反推稳 —— BOLT/PGO 过的内核里那附近还躺着别的指针，按地址找容易认错。

用法:
    python3 tools/find-kallsyms.py kernel.bin -o kallsyms.txt
"""
from __future__ import annotations

import os
import argparse
import pathlib
import re
import struct
import sys

MIN_MARKERS = 128
MAX_MARKERS = 4096
STEP_MIN = 4
STEP_MAX = 400000
NAME_WINDOW = 8 << 20
IDENT = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")


def align(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def find_markers(img: bytes):
    """markers：4 对齐、首元素 0、严格递增、步长稳定。"""
    out = []
    n = len(img)
    o = 0
    while o + 4 <= n:
        if img[o:o + 4] == b"\0\0\0\0":
            run = 1
            p = o + 4
            prev = 0
            while p + 4 <= n and run < MAX_MARKERS:
                v = u32(img, p)
                d = v - prev
                if d <= STEP_MIN or d > STEP_MAX:
                    break
                run += 1
                prev = v
                p += 4
            if run >= MIN_MARKERS:
                out.append((o, run))
                o = p
                continue
        o += 4
    return out


def parse_tokens(img: bytes, start: int):
    tokens = []
    p = start
    for _ in range(256):
        q = img.find(b"\0", p, p + 512)
        if q < 0:
            return None, p
        tok = img[p:q]
        # 首项允许为空：6.1.128-gdb3dc12cc397 的 token_table[0] 就是空串
        if (not tok and not tokens) or any(c < 0x20 or c > 0x7E for c in tok):
            return None, p
        # token_table 的条目不可能为空；空串说明起点落在 NUL 填充里
        tokens.append(tok)
        p = q + 1
    return tokens, p


def read_record(img: bytes, q: int):
    ln = img[q]
    q += 1
    if ln & 0x80:
        ln = (ln & 0x7F) | (img[q] << 7)
        q += 1
    return ln, q


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("image", type=pathlib.Path)
    ap.add_argument("-o", "--out", type=pathlib.Path, default=pathlib.Path("kallsyms.txt"))
    args = ap.parse_args()

    img = args.image.read_bytes()
    print(f"[*] image {len(img)} B")

    markers_hits = find_markers(img)
    print(f"[*] markers 候选: {[(hex(o), m) for o, m in markers_hits]}")
    if not markers_hits:
        print("[-] 没有 markers 特征，可能不是 BASE_RELATIVE 布局", file=sys.stderr)
        return 1

    for markers_off, mcount in markers_hits:
        markers = [u32(img, markers_off + 4 * i) for i in range(mcount)]

        markers_end = markers_off + 4 * mcount

        def load_table(off):
            """table_off → (tokens, table_end, ti_off)；任何一步不成立返回 None。"""
            toks, tend = parse_tokens(img, off)
            if toks is None:
                return None
            # token_table 终止后到 token_index 之间可能有奇数字节填充（6.6.139 是 +7），
            # 逐字节找 256 个严格递增、首项为 0 的 u16
            for cand in range(tend, min(tend + 24, len(img) - 514)):
                if u16(img, cand) != 0:
                    continue
                vals = [u16(img, cand + 2 * i) for i in range(256)]
                if all(vals[i] < vals[i + 1] for i in range(255)):
                    return toks, tend, cand
            return None

        # 常规布局：markers 之后 8 字节对齐就是 token 表；
        # 但 6.12.69 这类 build 的 token 表紧贴 markers 结束处（不补齐），
        # 所以把对齐点前后都试一遍。
        got = None
        used_off = align(markers_end, 8)
        for cand_off in (used_off, markers_end, markers_end + 4,
                         markers_end + 8, used_off + 4, used_off - 4):
            if cand_off < 0:
                continue
            got = load_table(cand_off)
            if got is not None:
                used_off = cand_off
                break
        if got is None:
            # 6.4+ 的 kallsyms_seqs_of_names（Android 6.1 也 backport 了）：
            # markers 之后紧跟 3 字节/条的排序表，token 表在 3*num_syms 之后，
            # 无对齐填充。num_syms 由 markers 条数反推在 ((m-1)*256, m*256]。
            for k in range((mcount - 1) * 256, mcount * 256 + 1):
                cand = markers_end + 3 * k
                got = None
                for extra in range(0, 4):
                    got = load_table(cand + extra)
                    if got is not None:
                        cand += extra
                        break
                if got is not None:
                    used_off = cand
                    print(f"[*] markers 后有 seqs_of_names：num_syms={k} "
                          f"({3 * k} B)，token 表跳过该表")
                    break
        if got is None:
            continue
        tokens, table_end, ti_off = got
        table_off = used_off

        # 用 token_index 反解 token 表基址：要求 T+idx[i]-1 处恰好是 NUL。
        # markers 后面可能夹着 3 字节/条的 seqs 表，近似起点会差几个字节。
        tidx = [u16(img, ti_off + 2 * i) for i in range(256)]
        for delta in range(-32, 33):
            T = used_off + delta
            if T < 0:
                continue
            if not all(T + tidx[i] - 1 >= 0 and img[T + tidx[i] - 1] == 0
                       for i in range(1, 256)):
                continue
            toks2 = []
            for i in range(256):
                s = T + tidx[i]
                e = T + tidx[i + 1] - 1 if i < 255 else img.find(b"\0", s, s + 64)
                toks2.append(img[s:e])
            if all(len(t) <= 512 and all(0x20 <= c <= 0x7E for c in t) for t in toks2):
                tokens = toks2
                table_off = T
                break

        # names 起点：窗口内找“第一条记录像标识符”，且从该点走 256 条正好到 markers[1]
        names_start = None
        lo = max(0, markers_off - NAME_WINDOW)
        p = lo
        while p < markers_off:
            ln, q = read_record(img, p)
            if not (1 <= ln <= 64) or q + ln > markers_off:
                p += 1
                continue
            name = b"".join(tokens[b] for b in img[q:q + ln]).decode("latin1")
            if not IDENT.match(name[1:] or "x"):
                p += 1
                continue
            qq = p
            ok = True
            for _ in range(256):
                l2, qq = read_record(img, qq)
                if not (1 <= l2 <= 512) or qq + l2 > len(img):
                    ok = False
                    break
                qq += l2
            # 走 256 条之后正好停在符号 256 的记录起点 = markers[1]
            if ok and (qq - p) == markers[1]:
                # 收集所有通过快速筛选的候选；真正 names 起点必须用完整 markers 核验
                q = p
                cnt = 0
                positions = []
                while q < markers_off:
                    start = q
                    ln, q2 = read_record(img, q)
                    if not (1 <= ln <= 512):
                        # 名字区在 markers 之前就结束（其后是填充/其它数据），到此为止
                        break
                        break
                    if q2 + ln > markers_off:
                        # names 区正好结束在 markers 起点（没有尾部填充）
                        break
                    if cnt % 256 == 0:
                        positions.append(start - p)
                    q = q2 + ln
                    cnt += 1
                if cnt > 0 and positions[:mcount] == markers:
                    names_start = p
                    count = cnt
                    break
            p += 1
        if names_start is None:
            continue
            continue

        # offsets/relative_base 有两种排布：A 在 token_index 之后；
        # B 在 names 之前（offsets, relative_base, num_syms, names, …）。
        def layout_ok(off_off, b):
            if not (0xFFFFFF8000000000 <= b < 0xFFFFFFFFFFFFFFFF) or (b & 0xFFF):
                return False
            if off_off < 0 or off_off + 4 * count + 8 > len(img):
                return False
            run = []
            for i in range(min(4096, count)):
                o = u32(img, off_off + 4 * i)
                run.append(b - (0x100000000 - o) if o >= 0x80000000 else b + o)
            lo, hi = b - 0x2000000, b + 0x2000000
            if not all(lo <= a <= hi for a in run):
                return False
            mono = sum(1 for i in range(1, len(run)) if run[i] >= run[i - 1])
            return mono >= len(run) * 9 // 10

        cands = [(align(ti_off + 512, 4),
                  align(ti_off + 512 + 4 * count, 8))]
        for o in range(max(0, names_start - 0x800), names_start):
            v = u64(img, o)
            if 0xFFFFFF8000000000 <= v < 0xFFFFFFFFFFFFFFFF and (v & 0xFFF) == 0:
                cands.append((o - 4 * count, o))
                # 9.514: 个别 build（6.1.128-gdb3dc12cc397）在 offsets 与 relative_base
                # 之间还多一个 u32，按 -4*count 取会整体错位 1 个符号（函数全落在邻居身上，
                # 名字却仍然"看起来对"）。两种起点都试，用 linux_banner 做硬校验。
                cands.append((o - 4 * count - 4, o))

        def banner_ok(off_off, b):
            """linux_banner 的地址必须正好落在 "Linux version " 字符串上。"""
            q = names_start
            for i in range(count):
                ln, q = read_record(img, q)
                raw = b"".join(tokens[x] for x in img[q:q + ln]).decode("latin1")
                q += ln
                if raw[1:] != "linux_banner":
                    continue
                off = u32(img, off_off + 4 * i)
                addr = b - (0x100000000 - off) if off >= 0x80000000 else b + off
                o = addr - b
                return 0 <= o < len(img) - 16 and img[o:o + 14] == b"Linux version "
            return False

        valids = []
        for off_off, b_off in cands:
            if b_off < 0 or b_off + 8 > len(img) or off_off < 0:
                continue
            b = u64(img, b_off)
            if layout_ok(off_off, b):
                valids.append((off_off, b_off, b))
        picked = None
        for c in valids:
            if banner_ok(c[0], c[2]):
                picked = c
                break
        if picked is None and valids:
            picked = valids[0]
            if len(valids) > 1:
                print("[!] linux_banner 校验未通过，退回首个布局候选（地址可能整体错位）")
        if picked is None:
            continue
        offsets_off, base_off, base = picked

        print(f"[+] markers@{markers_off:#x} tokens@{table_off:#x} index@{ti_off:#x} "
              f"offsets@{offsets_off:#x} names@{names_start:#x}")
        print(f"[+] num_syms={count} relative_base={base:#x}")

        out = []
        q = names_start
        bad = 0
        for i in range(count):
            ln, q = read_record(img, q)
            raw = b"".join(tokens[b] for b in img[q:q + ln]).decode("latin1")
            q += ln
            off = u32(img, offsets_off + 4 * i)
            addr = base - (0x100000000 - off) if off >= 0x80000000 else base + off
            typ, name = raw[0], raw[1:]
            if not IDENT.match(name or ""):
                bad += 1
            out.append((addr, typ, name))

        mono = sum(1 for i in range(1, len(out)) if out[i][0] >= out[i - 1][0])
        print(f"[*] {len(out)} symbols, 地址单调 {mono}/{len(out)-1}, 名称异常 {bad}")
        args.out.write_text("".join(f"{a:016x} {t} {n}\n" for a, t, n in out), encoding="utf-8")
        print(f"[+] wrote {args.out}")

        idx = {}
        for a, _t, n in out:
            idx.setdefault(n, a)
        for want in ("_text", "do_timer_create", "prepare_creds", "copy_process",
                     "selinux_state", "panic_on_warn", "root_user",
                     "init_user_ns", "init_ucounts", "init_groups"):
            print(f"    {want:18s} {idx.get(want, 0):#018x}")
        return 0

    print("[-] 没解析出 kallsyms", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
