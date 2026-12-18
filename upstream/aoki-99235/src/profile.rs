// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Aoki-Shinshi

//! Per-kernel link addresses for the 99235 chain.
//!
//! With no `CVE99235_PROFILE`, the historical g142 defaults are retained.
//! An explicitly supplied profile is strict: all seven link addresses and the
//! exact running release are required, and any error is fatal to the caller.

use std::fs;

pub const RELEASE_G142: &str = "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k";

#[derive(Clone, Debug)]
pub struct Profile {
    pub release: String,
    pub trace_event_reg: u64,
    pub global_trace: u64,
    pub named_triggers: u64,
    pub trigger_hist_cmd: u64,
    pub init_task: u64,
    pub ok_to_free_tracepoints: u64,
    pub selinux_state: u64,
    /// task_struct field offsets (BTF). Defaults are the 6.12 layout; a
    /// 6.6 profile must state trace_layout=66 and all four offsets.
    pub task_tasks_off: u64,
    pub task_pid_off: u64,
    pub task_real_cred_off: u64,
    pub task_cred_off: u64,
    pub trace_layout: u64,
}

impl Profile {
    pub fn g142() -> Self {
        Self {
            release: RELEASE_G142.to_string(),
            trace_event_reg: 0xffffffc0_8057ba20,
            global_trace: 0xffffffc0_826040e0,
            named_triggers: 0xffffffc0_826061f8,
            trigger_hist_cmd: 0xffffffc0_82606710,
            init_task: 0xffffffc0_8255dac0,
            ok_to_free_tracepoints: 0xffffffc0_827c0e24,
            selinux_state: 0xffffffc0_827e7a60,
            task_tasks_off: 0x638,
            task_pid_off: 0x708,
            task_real_cred_off: 0x8f8,
            task_cred_off: 0x900,
            trace_layout: 612,
        }
    }

    pub fn from_text(text: &str) -> Result<Self, String> {
        // Defaults make the field assignments concise, but `seen` and the
        // cleared release ensure that no g142 value can fill a partial file.
        let mut profile = Self::g142();
        profile.release.clear();
        let mut seen = [false; 7];
        let mut layout_66 = false;
        let mut seen_tasks = false;
        let mut seen_pid = false;
        let mut seen_real_cred = false;
        let mut seen_cred = false;
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("profile line {} has no '='", index + 1))?;
            let key = key.trim();
            let value = value.trim();
            match key {
                "release" => profile.release = value.to_string(),
                // The token is documentary; release is the compatibility key.
                "token" => {}
                "trace_event_reg" => {
                    profile.trace_event_reg = parse_num(key, value)?;
                    seen[0] = true;
                }
                "global_trace" => {
                    profile.global_trace = parse_num(key, value)?;
                    seen[1] = true;
                }
                "named_triggers" => {
                    profile.named_triggers = parse_num(key, value)?;
                    seen[2] = true;
                }
                "trigger_hist_cmd" => {
                    profile.trigger_hist_cmd = parse_num(key, value)?;
                    seen[3] = true;
                }
                "init_task" => {
                    profile.init_task = parse_num(key, value)?;
                    seen[4] = true;
                }
                "ok_to_free_tracepoints" => {
                    profile.ok_to_free_tracepoints = parse_num(key, value)?;
                    seen[5] = true;
                }
                "selinux_state" => {
                    profile.selinux_state = parse_num(key, value)?;
                    seen[6] = true;
                }
                "trace_layout" | "layout" => {
                    profile.trace_layout = parse_num(key, value)?;
                    match profile.trace_layout {
                        66 => layout_66 = true,
                        612 => layout_66 = false,
                        other => {
                            return Err(format!("profile key {key} has unsupported layout {other}"))
                        }
                    }
                }
                "ts_off_tasks" => {
                    profile.task_tasks_off = parse_num(key, value)?;
                    seen_tasks = true;
                }
                "ts_off_pid" => {
                    profile.task_pid_off = parse_num(key, value)?;
                    seen_pid = true;
                }
                "ts_off_real_cred" => {
                    profile.task_real_cred_off = parse_num(key, value)?;
                    seen_real_cred = true;
                }
                "ts_off_cred" => {
                    profile.task_cred_off = parse_num(key, value)?;
                    seen_cred = true;
                }
                _ => {}
            }
        }
        if profile.release.trim().is_empty() {
            return Err("profile missing release".to_string());
        }
        const NAMES: [&str; 7] = [
            "trace_event_reg",
            "global_trace",
            "named_triggers",
            "trigger_hist_cmd",
            "init_task",
            "ok_to_free_tracepoints",
            "selinux_state",
        ];
        let missing: Vec<&str> = NAMES
            .iter()
            .zip(seen)
            .filter_map(|(name, present)| if present { None } else { Some(*name) })
            .collect();
        if !missing.is_empty() {
            return Err(format!("profile missing keys: {}", missing.join(",")));
        }
        if layout_66 || profile.release.trim().starts_with("6.6.") {
            if !layout_66 {
                return Err("6.6 profile missing trace_layout=66".to_string());
            }
            let mut tmissing = Vec::new();
            if !seen_tasks {
                tmissing.push("ts_off_tasks");
            }
            if !seen_pid {
                tmissing.push("ts_off_pid");
            }
            if !seen_real_cred {
                tmissing.push("ts_off_real_cred");
            }
            if !seen_cred {
                tmissing.push("ts_off_cred");
            }
            if !tmissing.is_empty() {
                return Err(format!(
                    "6.6 profile missing task layout keys: {}",
                    tmissing.join(",")
                ));
            }
        }
        Ok(profile)
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("profile {path}: {e}"))?;
        Self::from_text(&text).map_err(|e| format!("profile {path}: {e}"))
    }

    pub fn validate_release(&self, running: &str) -> Result<(), String> {
        let running = running.trim();
        if running.is_empty() {
            return Err("running kernel release is empty".to_string());
        }
        if self.release.trim() != running {
            return Err(format!(
                "profile release mismatch: profile={} running={running}; refusing",
                self.release
            ));
        }
        Ok(())
    }

    pub fn load_for_release(path: &str, running: &str) -> Result<Self, String> {
        let profile = Self::load(path)?;
        profile.validate_release(running)?;
        Ok(profile)
    }

    /// Load the optional process profile.  No profile and no require flag is
    /// the only path that returns `Ok(None)` and thereby selects g142 in main.
    pub fn from_env() -> Result<Option<Self>, String> {
        let path = match std::env::var("CVE99235_PROFILE") {
            Ok(path) if path.trim().is_empty() => {
                return Err("CVE99235_PROFILE is empty; refusing g142 fallback".to_string())
            }
            Ok(path) => Some(path),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("CVE99235_PROFILE is not valid UTF-8".to_string())
            }
        };
        let Some(path) = path else {
            if std::env::var("CVE99235_REQUIRE_PROFILE")
                .map(|v| v.trim() == "1")
                .unwrap_or(false)
            {
                return Err(
                    "CVE99235_REQUIRE_PROFILE=1 but CVE99235_PROFILE is not set; refusing"
                        .to_string(),
                );
            }
            return Ok(None);
        };
        let running = kernel_release()?;
        Self::load_for_release(path.trim(), &running).map(Some)
    }
}

fn parse_num(key: &str, value: &str) -> Result<u64, String> {
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    };
    parsed.map_err(|_| format!("profile key {key} has invalid integer '{value}'"))
}

#[repr(C)]
struct UtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

extern "C" {
    fn uname(buf: *mut UtsName) -> i32;
}

/// The App/shell supplies the exact release because Android can deny
/// `/proc/sys/kernel/osrelease`; uname(2) and procfs remain manual-run backups.
fn kernel_release() -> Result<String, String> {
    match std::env::var("CVE99235_RELEASE") {
        Ok(release) if !release.trim().is_empty() => return Ok(release.trim().to_string()),
        Ok(_) => return Err("CVE99235_RELEASE is empty".to_string()),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("CVE99235_RELEASE is not valid UTF-8".to_string())
        }
    }

    let mut uts: UtsName = unsafe { std::mem::zeroed() };
    if unsafe { uname(&mut uts) } == 0 {
        let end = uts
            .release
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(uts.release.len());
        let release = String::from_utf8_lossy(&uts.release[..end])
            .trim()
            .to_string();
        if !release.is_empty() {
            return Ok(release);
        }
    }
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|v| v.trim().to_string())
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "running kernel release unavailable".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELEASE_G52: &str = "6.12.81-android16-6-g52d15df5db87-abogki576042287-4k";
    const G52: &str = "release=6.12.81-android16-6-g52d15df5db87-abogki576042287-4k\n\
token=g52d15df5db87\n\
trace_event_reg=0xffffffc0805eb5f8\n\
global_trace=0xffffffc0827343d0\n\
named_triggers=0xffffffc082736518\n\
trigger_hist_cmd=0xffffffc082736a30\n\
init_task=0xffffffc08268d980\n\
ok_to_free_tracepoints=0xffffffc082907e2c\n\
selinux_state=0xffffffc08292ebc8\n";

    #[test]
    fn g52_profile_has_the_exact_seven_links() {
        let p = Profile::from_text(G52).unwrap();
        assert_eq!(p.release, RELEASE_G52);
        assert_eq!(p.trace_event_reg, 0xffffffc0_805eb5f8);
        assert_eq!(p.global_trace, 0xffffffc0_827343d0);
        assert_eq!(p.named_triggers, 0xffffffc0_82736518);
        assert_eq!(p.trigger_hist_cmd, 0xffffffc0_82736a30);
        assert_eq!(p.init_task, 0xffffffc0_8268d980);
        assert_eq!(p.ok_to_free_tracepoints, 0xffffffc0_82907e2c);
        assert_eq!(p.selinux_state, 0xffffffc0_8292ebc8);
        assert!(p.validate_release(RELEASE_G52).is_ok());
    }

    #[test]
    fn wrong_release_is_rejected_without_fallback() {
        let p = Profile::from_text(G52).unwrap();
        let error = p.validate_release(RELEASE_G142).unwrap_err();
        assert!(error.contains("profile release mismatch"));
        assert!(error.contains(RELEASE_G52));
        assert!(error.contains(RELEASE_G142));
    }

    #[test]
    fn partial_or_missing_profile_is_an_error() {
        let partial = G52.replace("global_trace=0xffffffc0827343d0\n", "");
        let error = Profile::from_text(&partial).unwrap_err();
        assert!(error.contains("global_trace"));

        let missing = std::env::temp_dir().join(format!(
            "cve99235-profile-definitely-missing-{}",
            std::process::id()
        ));
        let error = Profile::load_for_release(&missing.to_string_lossy(), RELEASE_G52).unwrap_err();
        assert!(error.contains("profile"));
    }

    #[test]
    fn sixty_six_profile_maps_task_offsets() {
        let text = "release=6.6.139-android15-8-g160d27909d27-abogki586174352-4k\n\
            trace_event_reg=0xffffffc0801811a8\n\
            global_trace=0xffffffc082236fb0\n\
            named_triggers=0xffffffc082239140\n\
            trigger_hist_cmd=0xffffffc082239658\n\
            init_task=0xffffffc08219e080\n\
            ok_to_free_tracepoints=0xffffffc0823c007c\n\
            selinux_state=0xffffffc0823db420\n\
            trace_layout=66\n\
            ts_off_tasks=0x550\n\
            ts_off_pid=0x618\n\
            ts_off_real_cred=0x818\n\
            ts_off_cred=0x820\n";
        let p = Profile::from_text(text).unwrap();
        assert_eq!(p.task_tasks_off, 0x550);
        assert_eq!(p.task_pid_off, 0x618);
        assert_eq!(p.task_real_cred_off, 0x818);
        assert_eq!(p.task_cred_off, 0x820);
        assert_eq!(p.trace_layout, 66);
        let missing = text.replace("ts_off_cred=0x820\n", "");
        assert!(Profile::from_text(&missing)
            .unwrap_err()
            .contains("ts_off_cred"));
        let no_layout = text.replace("trace_layout=66\n", "");
        assert!(Profile::from_text(&no_layout)
            .unwrap_err()
            .contains("trace_layout"));
    }

    #[test]
    fn explicit_env_errors_never_fall_back() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("cve99235-env-profile-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile");
        fs::write(&path, G52).unwrap();

        // SAFETY: this is the only test that reads or writes these variables,
        // accesses are serialized above, and no device/exploit path is run.
        unsafe {
            std::env::set_var("CVE99235_PROFILE", &path);
            std::env::set_var("CVE99235_RELEASE", RELEASE_G142);
            std::env::set_var("CVE99235_REQUIRE_PROFILE", "1");
        }
        assert!(Profile::from_env()
            .unwrap_err()
            .contains("profile release mismatch"));

        unsafe { std::env::set_var("CVE99235_RELEASE", RELEASE_G52) };
        assert_eq!(
            Profile::from_env().unwrap().unwrap().trace_event_reg,
            0xffffffc0_805eb5f8
        );

        unsafe { std::env::set_var("CVE99235_PROFILE", dir.join("missing")) };
        assert!(Profile::from_env().unwrap_err().contains("profile"));

        unsafe { std::env::remove_var("CVE99235_PROFILE") };
        assert!(Profile::from_env()
            .unwrap_err()
            .contains("CVE99235_REQUIRE_PROFILE=1"));

        unsafe {
            std::env::remove_var("CVE99235_REQUIRE_PROFILE");
            std::env::remove_var("CVE99235_RELEASE");
        }
        assert!(Profile::from_env().unwrap().is_none());
        let _ = fs::remove_file(path);
        let _ = fs::remove_dir(dir);
    }

    #[test]
    fn no_profile_defaults_are_the_original_g142_links() {
        let p = Profile::g142();
        assert_eq!(p.release, RELEASE_G142);
        assert_eq!(p.trace_event_reg, 0xffffffc0_8057ba20);
        assert_eq!(p.global_trace, 0xffffffc0_826040e0);
        assert_eq!(p.named_triggers, 0xffffffc0_826061f8);
        assert_eq!(p.trigger_hist_cmd, 0xffffffc0_82606710);
        assert_eq!(p.init_task, 0xffffffc0_8255dac0);
        assert_eq!(p.ok_to_free_tracepoints, 0xffffffc0_827c0e24);
        assert_eq!(p.selinux_state, 0xffffffc0_827e7a60);
    }
}
