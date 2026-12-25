//! Strict, profile-only kernel parameters for CVE-2026-53361.
//! No g142/other build defaults live in the binary: every run must load an
//! explicit profile; missing, duplicate or unknown keys are fatal.

use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub worker_cfi_link: u64,
    pub worker_cfi_link_alt: u64,
    pub selinux_link: u64,
    pub cred_alloc_link: u64,
    pub cred_site_low21: u64,
    pub skbdata_link: u64,
    pub skbdata_site_low21: u64,
    pub cred_req: u64,
    pub cred_uid_off: u64,
    pub cred_fsuid_off: u64,
    pub cred_caps_off: u64,
    pub target_link: u64,
    pub do_ni_syscall_link: u64,
    pub sig_enforce_link: u64,
    pub uhid_waitq_off: u64,
    pub uhid_input_data_off: u64,
    pub uhid_read_base_off: u64,
    pub uhid_worker_off: u64,
    pub skb_data_off: u64,
    pub skb_head_off: u64,
    pub skb_users_off: u64,
}

impl Profile {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let mut m: HashMap<String, String> = HashMap::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let (k, v) = line.split_once('=').ok_or_else(|| format!("line {} missing '='", i + 1))?;
            let (k, v) = (k.trim(), v.trim());
            if m.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!("duplicate profile key: {k}"));
            }
        }
        let hex = |k: &str| -> Result<u64, String> {
            let v = m.get(k).ok_or_else(|| format!("missing profile key: {k}"))?;
            let h = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).ok_or_else(|| format!("{k} must be hexadecimal"))?;
            u64::from_str_radix(h, 16).map_err(|_| format!("bad hex {k}={v}"))
        };
        let dec = |k: &str| -> Result<u64, String> {
            let v = m.get(k).ok_or_else(|| format!("missing profile key: {k}"))?;
            v.parse().map_err(|_| format!("bad decimal {k}={v}"))
        };
        let p = Self {
            worker_cfi_link: hex("worker_cfi_link")?,
            worker_cfi_link_alt: hex("worker_cfi_link_alt")?,
            selinux_link: hex("selinux_link")?,
            cred_alloc_link: hex("cred_alloc_link")?,
            cred_site_low21: hex("cred_site_low21")?,
            skbdata_link: hex("skbdata_link")?,
            skbdata_site_low21: hex("skbdata_site_low21")?,
            cred_req: dec("cred_req")?,
            cred_uid_off: hex("cred_uid_off")?,
            cred_fsuid_off: hex("cred_fsuid_off")?,
            cred_caps_off: hex("cred_caps_off")?,
            target_link: hex("target_link")?,
            do_ni_syscall_link: hex("do_ni_syscall_link")?,
            sig_enforce_link: m.get("sig_enforce_link").map(|_| hex("sig_enforce_link")).transpose()?.unwrap_or(0),
            uhid_waitq_off: hex("uhid_waitq_off")?,
            uhid_input_data_off: hex("uhid_input_data_off")?,
            uhid_read_base_off: hex("uhid_read_base_off")?,
            uhid_worker_off: hex("uhid_worker_off")?,
            skb_data_off: hex("skb_data_off")?,
            skb_head_off: hex("skb_head_off")?,
            skb_users_off: hex("skb_users_off")?,
        };
        for k in m.keys() {
            if !matches!(k.as_str(), "release" | "token" | "worker_cfi_link" | "worker_cfi_link_alt" | "selinux_link" | "cred_alloc_link" | "cred_site_low21" | "skbdata_link" | "skbdata_site_low21" | "cred_req" | "cred_uid_off" | "cred_fsuid_off" | "cred_caps_off" | "target_link" | "do_ni_syscall_link" | "sig_enforce_link" | "uhid_waitq_off" | "uhid_input_data_off" | "uhid_read_base_off" | "uhid_worker_off" | "skb_data_off" | "skb_head_off" | "skb_users_off") {
                return Err(format!("unknown profile key: {k}"));
            }
        }
        if p.worker_cfi_link == 0 || p.selinux_link == 0 || p.cred_alloc_link == 0 || p.skbdata_link == 0 || p.target_link == 0 || p.do_ni_syscall_link == 0 {
            return Err("required kernel address is zero".to_string());
        }
        Ok(p)
    }
}

static PROFILE: OnceLock<Profile> = OnceLock::new();
pub fn set(p: Profile) { let _ = PROFILE.set(p); }
pub fn get() -> &'static Profile { PROFILE.get().expect("CVE-2026-53361: --profile must be loaded before use") }
