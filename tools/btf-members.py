import struct, sys, pathlib
data = pathlib.Path(sys.argv[1]).read_bytes()
want = set(sys.argv[2:])
idx = data.find(b'\x9f\xeb\x01\x00')
hdr = data[idx:idx+24]
magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack('<HBBIIIII', hdr)
ts = idx+hdr_len+type_off; ss = idx+hdr_len+str_off
def s(o):
    e = data.find(b'\x00', ss+o); return data[ss+o:e].decode('utf-8','replace')
off = ts; found = {}
while off < ts + type_len:
    name_off, info, size_or_type = struct.unpack('<III', data[off:off+12])
    kind=(info>>24)&0x1F; vlen=info&0xFFFF; name=s(name_off); off+=12
    if kind in (4,5):
        mem=[]
        for _ in range(vlen):
            mn,mt,mo = struct.unpack('<III', data[off:off+12]); off+=12
            bit = (mo & 0xFFFFFF) if (mo >> 24) else mo
            mem.append((s(mn), bit))
        if name in want: found[name]=(size_or_type,mem)
    elif kind==3: off+=12
    elif kind==1: off+=4
    elif kind==6: off+=vlen*8
    elif kind==19: off+=vlen*12
    elif kind==13: off+=vlen*8
    elif kind==14: off+=4
    elif kind==15: off+=vlen*12
    elif kind==17: off+=4
    # TYPE_TAG(18) 没有额外载荷：type 已在公共 12 字节头里
for nm,(size,mem) in found.items():
    print(f"{nm}: size=0x{size:x} ({len(mem)})")
    for mn,bit in mem:
        if mn in ('head','data','users','truesize','waitq','worker','outq','serial','input'):
            print(f"   {mn:12s} off=0x{bit//8:x}")
