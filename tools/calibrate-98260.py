#!/usr/bin/env python3
"""Offline EK-98260 calibration: kernel Image + full kallsyms -> editable 17-key profile.
Port of Ek98260Calibrator/Ek98260Arm64 (Kotlin); no addresses are hard-coded."""
import argparse, pathlib, re, struct, sys
from symtool import _parse_btf_flat, token_of

def parse_btf_full(data):
    magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from('<HBBIIIII', data, 0)
    total = hdr_len + str_off + str_len
    if magic != 0xeb9f or ver != 1 or hdr_len != 24 or total > len(data): raise ValueError('BTF: bad header')
    tbase, tend, sbase = hdr_len + type_off, hdr_len + type_off + type_len, hdr_len + str_off
    def text(off):
        end = data.find(b'\0', sbase + off, sbase + str_len)
        if off < 0 or end < 0: return ''  # BTF string tail may be trimmed from a boot Image
        return data[sbase + off:end].decode('utf8', 'replace')
    rec, o = {}, tbase
    while o < tend:
        name_off, info, size = struct.unpack_from('<III', data, o)
        kind, vlen, kflag, nm, base = (info >> 24) & 31, info & 65535, info >> 31, text(name_off) if name_off else '', o + 12
        extra = {1:4,3:12,6:8,13:8,14:4,15:12,17:4,19:12}.get(kind,0)
        if kind in (4, 5):
            if base + vlen * 12 > tend: raise ValueError('BTF: truncated aggregate')
            members = {}
            for i in range(vlen):
                mo, mt, mb = struct.unpack_from('<III', data, base + i * 12)
                mname = text(mo) if mo else ''
                bitoff, bits = (mb & 0xffffff, mb >> 24) if kflag else (mb, 0)
                members.setdefault(mname, (bitoff >> 3, bits))
            rec.setdefault(nm, []).append((kind, members, size))
            extra = vlen * 12
        elif kind == 15: extra = vlen * 12
        elif kind == 6: extra = vlen * 8
        elif kind == 13: extra = vlen * 8
        elif kind == 19: extra = vlen * 12
        elif kind in (1,14,17): extra = 4
        elif kind not in (0,2,3,7,8,9,10,11,12,16,18): raise ValueError('BTF: unknown kind %d' % kind)
        o = base + extra
    if o != tend: raise ValueError('BTF: length mismatch')
    return rec

def find_btf(image):
    pos = 0
    while True:
        pos = image.find(b'\x9f\xeb\x01\x00', pos)
        if pos < 0: return None
        if pos + 24 <= len(image):
            magic, ver, flags, hl, to, tl, so, sl = struct.unpack_from('<HBBIIIII', image, pos)
            total = hl + so + sl
            type_complete = pos + hl + to + tl <= len(image)
            short_tail = pos + total > len(image) and type_complete
            if magic == 0xeb9f and ver == 1 and hl == 24 and tl >= 10000 and sl >= 1000 and to + tl <= so and (pos + total <= len(image) or short_tail):
                try:
                    # Some boot Images trim debug-string tails. Types are complete; zero-pad the
                    # missing string tail so required struct members remain readable.
                    chunk = image[pos:pos + total]
                    if short_tail: chunk += bytes(total - len(chunk))
                    rec = _parse_btf_flat(chunk)
                    names = {x['name'] for x in rec if x and x['kind'] == 4}
                    if all(n in names for n in ('task_struct','cred','k_itimer')): return rec
                except ValueError: pass
        pos += 1

def signed(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def find_cache_alloc_site(code, func_rel, extent, cache_rel, alloc_fns):
    MASK = 0xffffffff
    word = lambda off: struct.unpack_from('<I', code, off)[0] if 0 <= off <= len(code) - 4 else 0
    adrp, loaded, pending = {}, {}, None
    for i in range((extent + 3) // 4):
        rel = func_rel + i * 4; pc = rel; w = word(rel)
        if (w & 0xFC000000) == 0x94000000:
            target = (pc + signed(w & 0x03ffffff, 26) * 4) & MASK
            if pending is not None:
                if target in alloc_fns: return pc + 4
                pending = None
        elif (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1f
            imm21 = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3)
            adrp[rd] = ((pc & MASK) & 0xfffff000) + (signed(imm21, 21) << 12) & MASK
            loaded.pop(rd, None)
        elif (w & 0xFF000000) == 0x91000000:
            rd = w & 0x1f; rn = (w >> 5) & 0x1f; imm12 = (w >> 10) & 0xfff
            imm = imm12 << 12 if w & (1 << 22) else imm12
            bases = loaded.get(rn) or ((adrp[rn],) if rn in adrp else ())
            if bases: loaded[rd] = tuple((base + imm) & MASK for base in bases)
        elif (w & 0xFFE00C00) == 0x9A800000:  # csel rd, rn, rm, cond: both possible bases
            rd = w & 0x1f; rn = (w >> 5) & 0x1f; rm = (w >> 16) & 0x1f
            v = (loaded.get(rn) or ()) + (loaded.get(rm) or ())
            if v: loaded[rd] = v
        elif (w & 0xFFC00000) == 0xF9400000:
            rt = w & 0x1f; rn = (w >> 5) & 0x1f; imm = ((w >> 10) & 0xfff) << 3
            bases = loaded.get(rn) or ((adrp[rn],) if rn in adrp else ())
            if any(((base + imm) & MASK) == cache_rel for base in bases): pending = rt
    return None

def derive(release, image, symbols, rec):
    base = symbols['_text']; MASK = 0xffffffff
    vals = sorted({v - base for v in symbols.values() if v >= base and v - base <= 0x20000000})
    textrel = {v - base for v in symbols.values() if 0 < v - base <= len(image)}
    def rel(n): return symbols[n] - base if n in symbols else None
    def extent(r):
        nxt = next((x for x in vals if x > r), None)
        return nxt if nxt is not None and nxt < r + 0x20000 else r + 0x20000
    def site(fn, cache, allocs):
        r = rel(fn); c = rel(cache); a = {x & MASK for x in (rel(n) for n in allocs) if x is not None}
        if r is None or c is None or r >= len(image) or not a: raise ValueError('missing '+fn+'/'+cache)
        s = find_cache_alloc_site(image, r, extent(r), c & MASK, a)
        if s is None and fn == 'do_timer_create' and 'alloc_posix_timer' in symbols:
            # 6.12.81 moved the cache allocation out of line; record its true return site.
            helper = rel('alloc_posix_timer')
            target = helper & MASK
            found = False
            for o in range(r, min(extent(r), len(image)), 4):
                w = int.from_bytes(image[o:o + 4], 'little')
                if (w & 0xFC000000) == 0x94000000:
                    imm = signed(w & 0x03ffffff, 26)
                    if ((o + imm * 4) & MASK) == target:
                        found = True; break
            if found:
                s = find_cache_alloc_site(image, helper, extent(helper), c & MASK, a)
        if s is None: raise ValueError(fn+': cache allocation call site not found')
        return s
    ts = site('do_timer_create', 'posix_timers_cache', ['kmem_cache_alloc_noprof','kmem_cache_alloc'])
    try: as_ = site('copy_process', 'task_struct_cachep', ['kmem_cache_alloc_node_noprof','kmem_cache_alloc_node','kmem_cache_alloc_noprof','kmem_cache_alloc'])
    except ValueError: as_ = site('dup_task_struct', 'task_struct_cachep', ['kmem_cache_alloc_node_noprof','kmem_cache_alloc_node','kmem_cache_alloc_noprof','kmem_cache_alloc'])
    def struct_(n):
        xs = [x for x in rec if x and x['kind'] == 4 and x['name'] == n]
        if not xs: raise ValueError('BTF missing struct '+n)
        x = max(xs, key=lambda q: len(q['members']))
        return x['size'], {m[0]: (m[2] >> 3, m[3]) for m in x['members'] if m[0]}
    task_size, task_m = struct_('task_struct'); cred_size, cred_m = struct_('cred'); timer_size, _ = struct_('k_itimer')
    uid = cred_m['uid'][0]; off_task = task_m['cred'][0]
    kmi = '.'.join(release.split('-')[0].split('.')[:2])
    maxb = {'6.1':0x16c0,'6.6':0x16c0,'6.12':0x1640}.get(kmi, task_size)
    if not ((uid == 4 and cred_size == 0xb0) or (uid == 8 and cred_size == 0xb8)): raise ValueError('cred layout is not executable by EK-98260 runtime')
    vals_ = [base + ts, ts & 0x1fffff, as_ & 0x1fffff] + [symbols[n] for n in ('selinux_state','panic_on_warn','root_user','init_user_ns','init_ucounts','init_groups')] + [off_task, cred_size, (cred_size + 63)//64*64, (timer_size + 7)//8*8, task_size, maxb, uid, 0 if uid == 4 else 8]
    keys = ['static_timer_site','timer_site_low21','copy_process_low21','selinux_state','panic_on_warn','root_user','init_user_ns','init_ucounts','init_groups','off_task_cred','cred_req','cred_alloc','timer_alloc','task_alloc_bytes','task_alloc_max','cred_uid_off','selinux_cred_off']
    return '# EK-98260 calibrated kernel profile (editable text; link-time addresses)\nrelease=%s\n' % release + ''.join('%s=0x%x\n' % (k, v) for k, v in zip(keys, vals_))

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('image'); ap.add_argument('kallsyms'); ap.add_argument('--out-dir', required=True); ap.add_argument('--release', help='override release when the Image banner is a format placeholder'); a = ap.parse_args()
    image = pathlib.Path(a.image).read_bytes(); rec = find_btf(image)
    if rec is None: raise SystemExit('BTF not found')
    syms = {}
    for ln in pathlib.Path(a.kallsyms).read_text(encoding='utf-8').splitlines():
        p = ln.split()
        if len(p) >= 3:
            try: syms[p[2]] = int(p[0], 16)
            except ValueError: pass
    r = syms['_text']; rel = []
    b = image.find(b'Linux version ')
    rel = image[b:image.find(b'\0', b)].decode('latin1').split()[2] if b >= 0 else ''
    if a.release: rel = a.release
    elif '%' in rel or not rel: rel = pathlib.Path(a.image).stem
    text = derive(rel, image, syms, rec)
    out = pathlib.Path(a.out_dir); out.mkdir(parents=True, exist_ok=True)
    # Mirror Ek98260Profiles.token(): hash is the build suffix, not a dotted version.
    m = re.search(r'-g([0-9a-f]{12})(?:-|$)', rel)
    if rel == '6.1.157-android14-11-maybe-dirty': tok = '3cb4124251e1'
    elif m: tok = m.group(1)
    else: tok = __import__('hashlib').sha256(rel.encode()).hexdigest()[:12]
    f = out / ('ek98260-g%s.profile' % tok); f.write_text(text, encoding='utf-8', newline='\n'); print(f)
if __name__ == '__main__': main()