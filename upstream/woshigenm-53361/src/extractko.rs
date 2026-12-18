//! 9.470 (m12029): pull the kernel module a root manager ships inside its own
//! userspace blob (lib*.so) and keep only the one that belongs to the running
//! kernel.
//!
//! Why this exists: 9.469 loads a single fixed kernelsu-android15-6.6.ko baked
//! into the apk. That cannot follow the manager the user picked: SukiSU, Nova,
//! BakaSU, ReSukiSU and KernelSU-Next all embed one ET_REL object per KMI inside
//! their libksud-ish blob (Nova's libjupwjmcghn.so carries a bootstrap object,
//! GhostLock's libdfroot.so carries eight objects with vermagic 5.10.245 ...
//! 6.18.32-4k). Loading the wrong one is an ABI mismatch, so the selection has to
//! be made against uname -r on the device, not against a guess made at build time.
//!
//! Selection rule (deliberately stricter than the kernel's own gate):
//!   * a candidate must be name=kernelsu and match the KMI, where the KMI is the
//!     first two release components ("6.6" out of
//!     "6.6.118-android15-8-g554929766a0d-abogki544555896-4k");
//!   * an exact release match ("6.6.118") outranks a bare KMI match;
//!   * ties break on the larger .text.
//! The kernel would also accept a vermagic whose release differs in the tail
//! (same_magic() only compares the suffix after the first word when the module
//! carries CRCs), but picking the same KMI is what keeps the symbol CRCs honest,
//! so that is the bar used here.
//!
//! Usage: cve53361 extractko <blob.so> <out_dir> [kernel_release]
//! Exit 0 + <out_dir>/manager.ko written on success, 1 otherwise.

use std::fs;
use std::path::Path;

const SHT_NOBITS: u32 = 8;
const ET_REL: u16 = 1;
const EM_AARCH64: u16 = 183;

struct Cand {
    off: usize,
    end: usize,
    name: String,
    vermagic: String,
    text_size: u64,
    exact: bool,
    kmi: bool,
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// "6.6.118-android15-8-g554929766a0d-abogki544555896-4k" -> ("6.6.118", "6.6")
fn release_parts(release: &str) -> (String, String) {
    let ver: String = release
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut it = ver.split('.');
    let a = it.next().unwrap_or("");
    let b = it.next().unwrap_or("");
    let kmi = if a.is_empty() || b.is_empty() {
        String::new()
    } else {
        format!("{a}.{b}")
    };
    (ver, kmi)
}

/// 管理器给模块起的名字不一定是裸 "kernelsu"（KernelSU-Next 用 kernelsu，
/// SukiSU/Nova 用 kernelsu，个别混淆过的分支带后缀），大小写也不统一，
/// 所以按"名字里含 kernelsu"认；dfroot 这类无关驱动仍会被拒。
fn is_ksu_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("kernelsu")
}

fn modinfo_value(blob: &[u8], key: &str) -> Option<String> {
    let want = format!("{key}=");
    for field in blob.split(|c| *c == 0) {
        if let Ok(s) = std::str::from_utf8(field) {
            if let Some(v) = s.strip_prefix(want.as_str()) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Parse the ET_REL object that starts at off, if there is a well-formed one.
fn parse_at(data: &[u8], off: usize, kernel_ver: &str, kernel_kmi: &str) -> Option<Cand> {
    if data.get(off..off + 4)? != b"\x7fELF" {
        return None;
    }
    if *data.get(off + 4)? != 2 {
        return None; // not ELF64
    }
    if *data.get(off + 5)? != 1 {
        return None; // not little endian
    }
    if u16le(data, off + 16)? != ET_REL {
        return None;
    }
    if u16le(data, off + 18)? != EM_AARCH64 {
        return None;
    }
    let shoff = u64le(data, off + 40)? as usize;
    let shentsize = u16le(data, off + 58)? as usize;
    let shnum = u16le(data, off + 60)? as usize;
    let shstrndx = u16le(data, off + 62)? as usize;
    if shentsize < 64 || shnum == 0 || shnum > 256 || shstrndx >= shnum {
        return None;
    }
    let shbase = off.checked_add(shoff)?;
    let table_end = shbase.checked_add(shnum.checked_mul(shentsize)?)?;
    if table_end > data.len() {
        return None;
    }

    // Bounds: the object ends where the section table and every PROGBITS section
    // end. Anything past that belongs to the next embedded object.
    let mut end = table_end;
    let mut text_size = 0u64;
    let mut modinfo_off: Option<(usize, usize)> = None;
    for i in 0..shnum {
        let sh = shbase + i * shentsize;
        let sh_name = u32le(data, sh)? as usize;
        let sh_type = u32le(data, sh + 4)?;
        let sh_off = u64le(data, sh + 24)? as usize;
        let sh_size = u64le(data, sh + 32)? as usize;
        if sh_type != SHT_NOBITS {
            let sec_end = off.checked_add(sh_off)?.checked_add(sh_size)?;
            if sec_end > data.len() {
                return None; // truncated or not really a header
            }
            if sec_end > end {
                end = sec_end;
            }
        }
        if sh_type != SHT_NOBITS && sh_size > 0 {
            // section names come from the shstrtab section
            let str_sh = shbase + shstrndx * shentsize;
            let str_off = u64le(data, str_sh + 24)? as usize;
            let str_size = u64le(data, str_sh + 32)? as usize;
            let str_start = off.checked_add(str_off)?;
            if sh_name < str_size {
                let name_start = str_start + sh_name;
                let name_end = str_start + str_size;
                if name_end <= data.len() {
                    let raw = &data[name_start..name_end];
                    let len = raw.iter().position(|c| *c == 0).unwrap_or(0);
                    let nm = std::str::from_utf8(&raw[..len]).unwrap_or("");
                    if nm == ".modinfo" {
                        modinfo_off = Some((off + sh_off, sh_size));
                    } else if nm == ".text" {
                        text_size = sh_size as u64;
                    }
                }
            }
        }
    }
    if end <= off || end > data.len() {
        return None;
    }
    let (mi_off, mi_size) = modinfo_off?;
    let mi = data.get(mi_off..mi_off + mi_size)?;
    let name = modinfo_value(mi, "name")?;
    let vermagic = modinfo_value(mi, "vermagic").unwrap_or_default();
    let (vver, vkmi) = release_parts(&vermagic);
    let exact = !kernel_ver.is_empty() && vver == kernel_ver;
    let kmi = !kernel_kmi.is_empty() && vkmi == kernel_kmi;
    Some(Cand {
        off,
        end,
        name,
        vermagic,
        text_size,
        exact,
        kmi,
    })
}

pub fn extractko(args: &[String]) -> i32 {
    let blob_path = args.first().map(|s| s.as_str()).unwrap_or("");
    let out_dir = args.get(1).map(|s| s.as_str()).unwrap_or("");
    if blob_path.is_empty() || out_dir.is_empty() {
        eprintln!("usage: cve53361 extractko <blob.so> <out_dir> [kernel_release]");
        println!("HB53361_EXTRACTKO=none");
        println!("HB53361_EXTRACTKO_REASON=usage");
        return 2;
    }
    let release = match args.get(2).map(|s| s.trim().to_string()) {
        Some(r) if !r.is_empty() => r,
        _ => crate::kernel_release_guess(),
    };
    let (kver, kmi) = release_parts(&release);
    println!("[extractko] blob={blob_path}");
    println!("[extractko] kernel={release} ver={kver} kmi={kmi}");

    let data = match fs::read(blob_path) {
        Ok(d) => d,
        Err(e) => {
            println!("HB53361_EXTRACTKO=none");
            println!("HB53361_EXTRACTKO_REASON=read:{e}");
            eprintln!("[extractko] cannot read {blob_path}: {e}");
            return 1;
        }
    };

    let mut elves = 0usize;
    let mut rels = 0usize;
    let mut cands: Vec<Cand> = Vec::new();
    let mut i = 0usize;
    while i + 64 <= data.len() {
        let hit = data[i..].windows(4).position(|w| w == b"\x7fELF");
        let Some(d) = hit else { break };
        let off = i + d;
        if u16le(&data, off + 16) == Some(ET_REL) && u16le(&data, off + 18) == Some(EM_AARCH64) {
            rels += 1;
            if let Some(c) = parse_at(&data, off, &kver, &kmi) {
                if is_ksu_name(&c.name) {
                    cands.push(c);
                } else {
                    println!(
                        "[extractko] skip off=0x{:x} name={} vermagic={} (not a ksu module)",
                        c.off,
                        c.name,
                        if c.vermagic.is_empty() { "-" } else { c.vermagic.as_str() }
                    );
                }
            }
        }
        elves += 1;
        i = off + 4;
    }
    println!(
        "[extractko] scan: elf_hits={elves} aarch64_rel={rels} kernelsu={}",
        cands.len()
    );
    for (n, c) in cands.iter().enumerate() {
        println!(
            "[extractko] cand{} off=0x{:x} size={} text={} vermagic={} kmi_match={} exact={}",
            n + 1,
            c.off,
            c.end - c.off,
            c.text_size,
            if c.vermagic.is_empty() {
                "-"
            } else {
                c.vermagic.as_str()
            },
            c.kmi as u8,
            c.exact as u8
        );
    }

    let mut fits: Vec<usize> = (0..cands.len()).filter(|n| cands[*n].kmi).collect();
    if fits.is_empty() {
        println!("HB53361_EXTRACTKO=none");
        println!("HB53361_EXTRACTKO_REASON=no_kmi_match:{kmi}");
        println!("[-] no embedded kernelsu object matches kernel {release}; not extracting");
        return 1;
    }
    fits.sort_by(|a, b| {
        let (ca, cb) = (&cands[*a], &cands[*b]);
        cb.exact
            .cmp(&ca.exact)
            .then(cb.text_size.cmp(&ca.text_size))
            .then((cb.end - cb.off).cmp(&(ca.end - ca.off)))
    });
    let pick = &cands[fits[0]];
    let out = Path::new(out_dir).join("manager.ko");
    if let Err(e) = fs::create_dir_all(out_dir) {
        println!("HB53361_EXTRACTKO=none");
        println!("HB53361_EXTRACTKO_REASON=mkdir:{e}");
        return 1;
    }
    let bytes = &data[pick.off..pick.end];
    if let Err(e) = fs::write(&out, bytes) {
        println!("HB53361_EXTRACTKO=none");
        println!("HB53361_EXTRACTKO_REASON=write:{e}");
        eprintln!("[extractko] cannot write {}: {e}", out.display());
        return 1;
    }
    println!("[+] {} bytes -> {}", bytes.len(), out.display());
    println!("HB53361_EXTRACTKO={}", out.display());
    println!("HB53361_EXTRACTKO_SIZE={}", bytes.len());
    println!(
        "HB53361_EXTRACTKO_VERMAGIC={}",
        if pick.vermagic.is_empty() {
            "-"
        } else {
            pick.vermagic.as_str()
        }
    );
    println!("HB53361_EXTRACTKO_KMI={kmi}");
    println!("HB53361_EXTRACTKO_EXACT={}", pick.exact as u8);
    0
}
