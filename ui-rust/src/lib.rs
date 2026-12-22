//! ExtractKit UI state and transition core.
//! Kotlin/Compose owns real I/O and pixels; Rust owns retained UI state and timing contracts.
//! 9.600: toast / matching ring / result-card morph / reduced-motion / manager page all live here.
use serde::{Deserialize, Serialize};
mod scene;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_longlong};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tab { Home, Calibration, Find, Thanks }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sheet { Backend, Manager, Log, Support, Kernel, Loader }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadPhase { Idle, Running, Complete, Dismissed }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DownloadUiState {
    pub phase: DownloadPhase,
    pub matched: bool,
    /// 9.600: 1250ms 环形匹配进行中（网页 .matching）。
    pub matching: bool,
    pub match_started_at_ms: Option<u64>,
    pub started: bool,
    pub done: u64,
    pub total: u64,
    pub speed_bps: f64,
    pub status: String,
    pub error: Option<String>,
    pub result_title: Option<String>,
    pub result_detail: Option<String>,
    pub result_kernel: Option<String>,
    pub hold_started_at_ms: Option<u64>,
    pub dismissed_at_ms: Option<u64>,
    pub vanished: bool,
}

impl DownloadUiState {
    fn new() -> Self {
        Self {
            phase: DownloadPhase::Idle,
            matched: false,
            matching: false,
            match_started_at_ms: None,
            started: false,
            done: 0,
            total: 1,
            speed_bps: 0.0,
            status: String::new(),
            error: None,
            result_title: None,
            result_detail: None,
            result_kernel: None,
            hold_started_at_ms: None,
            dismissed_at_ms: None,
            vanished: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiState {
    pub tab: Tab,
    pub dark: bool,
    pub safe_mode: bool,
    pub reduced_motion: bool,
    pub sheet: Option<Sheet>,
    pub sheet_held: Option<Sheet>,
    /// 根管理器面板内的二级页（0 = 主列表，1 = 已装应用）。关面板再开不丢。
    pub manager_page: u8,
    pub download: DownloadUiState,
    pub toast: String,
    pub toast_at_ms: Option<u64>,
    pub toast_seq: u64,
    pub interaction_seq: u64,
}

/// Easing ids mirror UiTiming on the Kotlin side.
pub const EASE_PAGE: u8 = 0;
pub const EASE_INDICATOR: u8 = 1;
pub const EASE_CAPSULE: u8 = 2;
pub const EASE_FAST_OUT_LINEAR_IN: u8 = 3;
pub const EASE_LINEAR: u8 = 4;
/// 网页 cubic-bezier(.4,0,.2,1)：匹配环 stroke-dashoffset。
pub const EASE_STANDARD: u8 = 5;
/// 网页 cubic-bezier(.34,1.56,.64,1)：下载胶囊出场 dlEnter。
pub const EASE_POP: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SpringSpec { pub damping_ratio: f32, pub stiffness: f32 }

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TransitionSpec {
    pub duration_ms: u32,
    pub delay_ms: u32,
    pub easing: u8,
    pub spring: Option<SpringSpec>,
    /// Companion fade duration for the same interaction (0 = no fade).
    pub fade_ms: u32,
}

impl TransitionSpec {
    pub const fn tween(duration_ms: u32, easing: u8) -> Self {
        Self { duration_ms, delay_ms: 0, easing, spring: None, fade_ms: 0 }
    }
    pub const fn delayed(duration_ms: u32, delay_ms: u32, easing: u8, fade_ms: u32) -> Self {
        Self { duration_ms, delay_ms, easing, spring: None, fade_ms }
    }
    pub const fn springed(damping_ratio: f32, stiffness: f32, fade_ms: u32) -> Self {
        Self { duration_ms: 0, delay_ms: 0, easing: EASE_LINEAR, spring: Some(SpringSpec { damping_ratio, stiffness }), fade_ms }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetVisibility { Enter, Exit, KeepHidden }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InteractionFrame {
    pub interaction: u64,
    pub from: Tab,
    pub to: Tab,
    pub enter: TransitionSpec,
    pub exit: TransitionSpec,
    pub navigation_indicator: TransitionSpec,
    pub retain_download: bool,
    pub target_visibility: TargetVisibility,
}

pub const PAGE_ENTER: TransitionSpec = TransitionSpec::tween(350, EASE_PAGE);
pub const PAGE_EXIT: TransitionSpec = TransitionSpec::tween(180, EASE_PAGE);
pub const TAB_INDICATOR: TransitionSpec = TransitionSpec::tween(400, EASE_INDICATOR);
pub const BUTTON_PRESS: TransitionSpec = TransitionSpec::tween(90, EASE_PAGE);
pub const BUTTON_RELEASE: TransitionSpec = TransitionSpec::tween(170, EASE_INDICATOR);
pub const BUTTON_ENTER: TransitionSpec = TransitionSpec::tween(560, EASE_CAPSULE);
pub const BUTTON_EXIT: TransitionSpec = TransitionSpec::tween(620, EASE_CAPSULE);
pub const SHEET_ENTER: TransitionSpec = TransitionSpec::springed(0.80, 420.0, 130);
pub const SHEET_EXIT: TransitionSpec = TransitionSpec::tween(210, EASE_FAST_OUT_LINEAR_IN);
pub const SCRIM_ENTER_MS: u32 = 170;
pub const SCRIM_EXIT_MS: u32 = 200;
pub const THEME_MIX: TransitionSpec = TransitionSpec::tween(360, EASE_PAGE);
pub const SAFE_MODE: TransitionSpec = TransitionSpec::tween(260, EASE_INDICATOR);
pub const DOWNLOAD_COMPLETE_HOLD_MS: u64 = 1300;
pub const DOWNLOAD_EXIT_MS: u64 = 620;

// ── 9.600：网页 ek-mainui.html 逐条抄来的时间线 ──
/// 匹配环 stroke-dashoffset 1.1s cubic-bezier(.4,0,.2,1)。
pub const MATCH_RING: TransitionSpec = TransitionSpec::tween(1100, EASE_STANDARD);
/// 点匹配到结果卡出现的总时长（网页 setTimeout(finish,1250)）。
pub const MATCHING_MS: u64 = 1250;
/// 匹配按钮 → 结果卡 morph：transform .58s cubic-bezier(.34,1.4,.5,1) + opacity .4s。
pub const RESULT_MORPH: TransitionSpec = TransitionSpec::delayed(580, 0, EASE_CAPSULE, 400);
/// 下载胶囊 dlEnter .5s cubic-bezier(.34,1.56,.64,1) delay .48s。
pub const DLGO_ENTER: TransitionSpec = TransitionSpec::delayed(500, 480, EASE_POP, 500);
/// 下载胶囊尺寸 width/min-width/padding .5s cubic-bezier(.3,1.3,.5,1)。
pub const CAPSULE_RESIZE: TransitionSpec = TransitionSpec::tween(500, EASE_CAPSULE);
/// 进度条 width .25s linear。
pub const PROGRESS_BAR: TransitionSpec = TransitionSpec::tween(250, EASE_LINEAR);
/// 完成对勾 scale .45s cubic-bezier(.34,1.56,.64,1)。
pub const CHECK_POP: TransitionSpec = TransitionSpec::tween(450, EASE_POP);
/// Toast：opacity .22s + transform .28s cubic-bezier(.34,1.4,.5,1)，停留 1800ms。
pub const TOAST_ENTER: TransitionSpec = TransitionSpec::delayed(280, 0, EASE_INDICATOR, 220);
pub const TOAST_EXIT: TransitionSpec = TransitionSpec::delayed(280, 0, EASE_INDICATOR, 220);
pub const TOAST_HOLD_MS: u64 = 1800;
pub const MATCH_TOAST: &str = "已匹配到 PPG-AN00 全量包";

impl UiState {
    pub fn new() -> Self {
        Self {
            tab: Tab::Home,
            dark: false,
            safe_mode: true,
            reduced_motion: false,
            sheet: None,
            sheet_held: None,
            manager_page: 0,
            download: DownloadUiState::new(),
            toast: String::new(),
            toast_at_ms: None,
            toast_seq: 0,
            interaction_seq: 0,
        }
    }

    pub fn enter_tab(&mut self, tab: Tab) -> Result<InteractionFrame, &str> {
        if self.tab == tab && self.sheet.is_none() { return Err("target tab is already visible"); }
        if self.sheet.is_some() { return Err("close the active sheet before changing tabs"); }
        self.interaction_seq += 1;
        let from = self.tab;
        self.tab = tab;
        let keep_hidden = self.download.vanished || self.download.phase == DownloadPhase::Dismissed;
        Ok(InteractionFrame {
            interaction: self.interaction_seq,
            from,
            to: tab,
            enter: PAGE_ENTER,
            exit: PAGE_EXIT,
            navigation_indicator: TAB_INDICATOR,
            retain_download: self.download.phase != DownloadPhase::Idle,
            target_visibility: if keep_hidden { TargetVisibility::KeepHidden } else { TargetVisibility::Enter },
        })
    }

    pub fn open_sheet(&mut self, sheet: Sheet) -> Result<TransitionSpec, &str> {
        if self.sheet == Some(sheet) { return Err("target sheet is already visible"); }
        self.interaction_seq += 1;
        self.sheet = Some(sheet);
        self.sheet_held = Some(sheet);
        Ok(SHEET_ENTER)
    }

    pub fn close_sheet(&mut self) -> Result<TransitionSpec, &str> {
        if self.sheet.is_none() { return Err("no active sheet to dismiss"); }
        self.interaction_seq += 1;
        self.sheet = None;
        Ok(SHEET_EXIT)
    }

    /// 根管理器面板的二级页：关面板再开、乃至切 tab，都不丢。
    pub fn set_manager_page(&mut self, page: u8) -> Result<(), &str> {
        if page > 1 { return Err("unknown manager page"); }
        if self.manager_page == page { return Err("manager page is already active"); }
        self.interaction_seq += 1;
        self.manager_page = page;
        Ok(())
    }

    pub fn set_download_progress(&mut self, done: u64, total: u64, speed_bps: f64) -> Result<(), &str> {
        if self.download.phase != DownloadPhase::Running { return Err("download is not running"); }
        if total == 0 || done < self.download.done || done > total || !speed_bps.is_finite() || speed_bps < 0.0 {
            return Err("download progress must be monotonic, bounded and finite");
        }
        self.download.done = done;
        self.download.total = total;
        self.download.speed_bps = speed_bps;
        Ok(())
    }

    pub fn set_download_status(&mut self, status: String) -> Result<(), &str> {
        if self.download.phase != DownloadPhase::Running { return Err("download is not running"); }
        self.download.status = status;
        Ok(())
    }

    pub fn begin_download(&mut self) -> Result<TransitionSpec, &str> {
        if self.download.phase == DownloadPhase::Running || self.download.phase == DownloadPhase::Complete {
            return Err("download is already in flight");
        }
        if self.download.matching { return Err("match is still in flight"); }
        if !self.download.matched { return Err("match a package before downloading"); }
        self.interaction_seq += 1;
        let matched = self.download.matched;
        self.download = DownloadUiState::new();
        self.download.matched = matched;
        self.download.started = true;
        self.download.phase = DownloadPhase::Running;
        Ok(BUTTON_ENTER)
    }

    /// 立即命中（重试路径用；首次点「匹配全量包」走 [UiState::begin_match]）。
    pub fn match_package(&mut self) -> Result<TransitionSpec, &str> {
        if self.download.matched || self.download.matching { return Err("package is already matched"); }
        self.interaction_seq += 1;
        self.download.matched = true;
        Ok(RESULT_MORPH)
    }

    /// 网页 #matchBtn：进入 1250ms 环形匹配，时钟到点由 tick 收口。
    pub fn begin_match(&mut self, now_ms: u64) -> Result<TransitionSpec, &str> {
        if self.download.matched { return Err("package is already matched"); }
        if self.download.matching { return Err("match is already in flight"); }
        self.interaction_seq += 1;
        self.download.matching = true;
        self.download.match_started_at_ms = Some(now_ms);
        Ok(MATCH_RING)
    }

    pub fn fail_download(&mut self, error: String) -> Result<(), &str> {
        if self.download.phase != DownloadPhase::Running { return Err("download is not running"); }
        self.download.phase = DownloadPhase::Idle;
        self.download.error = Some(error);
        self.download.speed_bps = 0.0;
        Ok(())
    }

    pub fn complete_download(&mut self, title: String, detail: String, kernel: Option<String>, now_ms: u64) -> Result<(), &str> {
        if self.download.phase != DownloadPhase::Running { return Err("download is not running"); }
        self.download.phase = DownloadPhase::Complete;
        self.download.done = self.download.total;
        self.download.speed_bps = 0.0;
        self.download.result_title = Some(title);
        self.download.result_detail = Some(detail);
        self.download.result_kernel = kernel;
        self.download.hold_started_at_ms = Some(now_ms);
        Ok(())
    }

    pub fn dismiss_download(&mut self, now_ms: u64) -> Result<TransitionSpec, &str> {
        if self.download.phase != DownloadPhase::Complete { return Err("completed download is not visible"); }
        self.interaction_seq += 1;
        self.download.phase = DownloadPhase::Dismissed;
        self.download.hold_started_at_ms = None;
        self.download.dismissed_at_ms = Some(now_ms);
        Ok(BUTTON_EXIT)
    }

    /// 网页 #toast：文案 + 1800ms 后自动收起；同文案重弹也重置计时。
    pub fn show_toast(&mut self, text: String, now_ms: u64) -> Result<TransitionSpec, &str> {
        if text.trim().is_empty() { return Err("toast text is required"); }
        self.interaction_seq += 1;
        self.toast = text;
        self.toast_at_ms = Some(now_ms);
        self.toast_seq += 1;
        Ok(TOAST_ENTER)
    }

    pub fn set_reduced_motion(&mut self, reduced: bool) {
        self.reduced_motion = reduced;
    }

    /// 纯时钟推进：匹配 1250ms → 命中；toast 1800ms → 收起；完成停留 1300ms → 退场 620ms → 消失。
    pub fn tick(&mut self, now_ms: u64) -> Option<TransitionSpec> {
        if self.download.matching {
            if let Some(started) = self.download.match_started_at_ms {
                if now_ms.saturating_sub(started) >= MATCHING_MS {
                    self.download.matching = false;
                    self.download.match_started_at_ms = None;
                    self.download.matched = true;
                    self.interaction_seq += 1;
                    let _ = self.show_toast(MATCH_TOAST.to_string(), now_ms);
                    return Some(RESULT_MORPH);
                }
            }
        }
        if !self.toast.is_empty() {
            if let Some(at) = self.toast_at_ms {
                if now_ms.saturating_sub(at) >= TOAST_HOLD_MS {
                    self.toast = String::new();
                    self.toast_at_ms = None;
                    self.interaction_seq += 1;
                    return Some(TOAST_EXIT);
                }
            }
        }
        match self.download.phase {
            DownloadPhase::Complete => {
                let started = self.download.hold_started_at_ms?;
                if now_ms.saturating_sub(started) >= DOWNLOAD_COMPLETE_HOLD_MS {
                    self.dismiss_download(now_ms).ok()
                } else { None }
            }
            DownloadPhase::Dismissed if !self.download.vanished => {
                let started = self.download.dismissed_at_ms?;
                if now_ms.saturating_sub(started) >= DOWNLOAD_EXIT_MS {
                    self.download.vanished = true;
                    self.interaction_seq += 1;
                }
                None
            }
            _ => None,
        }
    }

    /// 失败或已彻底消失的下载可以重来。
    pub fn reset_download(&mut self) -> Result<(), &str> {
        let retryable = (self.download.phase == DownloadPhase::Idle && self.download.error.is_some())
            || (self.download.phase == DownloadPhase::Dismissed && self.download.vanished);
        if !retryable { return Err("download is not in a resettable state"); }
        self.interaction_seq += 1;
        self.download = DownloadUiState::new();
        Ok(())
    }

    pub fn set_dark(&mut self, dark: bool) -> Result<TransitionSpec, &str> {
        if self.dark == dark { return Err("theme is already active"); }
        self.dark = dark;
        Ok(THEME_MIX)
    }

    pub fn set_safe_mode(&mut self, safe: bool) -> Result<TransitionSpec, &str> {
        if self.safe_mode == safe { return Err("safe mode is already active"); }
        self.safe_mode = safe;
        Ok(SAFE_MODE)
    }

    pub fn snapshot(&self) -> String { serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string()) }

    pub fn load(json: &str) -> Result<Self, String> {
        let state: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if state.download.total == 0 || state.download.done > state.download.total {
            return Err("invalid download progress".to_string());
        }
        if state.download.matching && state.download.matched {
            return Err("matching and matched cannot both be true".to_string());
        }
        if !state.download.speed_bps.is_finite() || state.download.speed_bps < 0.0 {
            return Err("invalid download speed".to_string());
        }
        if state.download.phase == DownloadPhase::Running && !state.download.matched {
            return Err("running download without matched package".to_string());
        }
        if state.download.matching && state.download.match_started_at_ms.is_none() {
            return Err("matching package without start timestamp".to_string());
        }
        if state.download.phase == DownloadPhase::Complete && state.download.hold_started_at_ms.is_none() {
            return Err("completed download without hold timestamp".to_string());
        }
        if state.download.phase == DownloadPhase::Dismissed && state.download.dismissed_at_ms.is_none() {
            return Err("dismissed download without exit timestamp".to_string());
        }
        if !state.toast.is_empty() && state.toast_at_ms.is_none() {
            return Err("visible toast without timestamp".to_string());
        }
        if state.manager_page > 1 {
            return Err("unknown manager page".to_string());
        }
        Ok(state)
    }
}

impl Default for UiState { fn default() -> Self { Self::new() } }

static GLOBAL_STATE: Mutex<Option<UiState>> = Mutex::new(None);

fn with_state<T>(f: impl FnOnce(&mut UiState) -> T) -> T {
    let mut guard = GLOBAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(UiState::new);
    f(state)
}

#[no_mangle]
pub extern "C" fn extractkit_ui_new() -> *mut UiState { Box::into_raw(Box::new(UiState::new())) }

#[no_mangle]
pub unsafe extern "C" fn extractkit_ui_free(state: *mut UiState) { if !state.is_null() { drop(Box::from_raw(state)); } }

#[no_mangle]
pub unsafe extern "C" fn extractkit_ui_snapshot(state: *mut UiState) -> *mut c_char {
    if state.is_null() { return std::ptr::null_mut(); }
    match CString::new((*state).snapshot()) { Ok(v) => v.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[no_mangle]
pub unsafe extern "C" fn extractkit_ui_string_free(value: *mut c_char) { if !value.is_null() { drop(CString::from_raw(value)); } }

#[no_mangle]
pub extern "C" fn extractkit_ui_global_snapshot() -> *mut c_char {
    match CString::new(with_state(|s| s.snapshot())) { Ok(v) => v.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[no_mangle]
pub extern "C" fn extractkit_ui_global_call(method: *const c_char, args: *const c_char, now_ms: c_longlong) -> *mut c_char {
    if method.is_null() { return std::ptr::null_mut(); }
    let method = unsafe { CStr::from_ptr(method) }.to_string_lossy().into_owned();
    let args = if args.is_null() { "{}".to_string() } else { unsafe { CStr::from_ptr(args) }.to_string_lossy().into_owned() };
    let out = if method == "scene" { scene::call(&args, now_ms.max(0) as u64) } else { with_state(|s| invoke(s, &method, &args, now_ms.max(0) as u64)) };
    match CString::new(out) { Ok(v) => v.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[no_mangle]
pub unsafe extern "C" fn extractkit_ui_call(state: *mut UiState, method: *const c_char, args: *const c_char, now_ms: u64) -> *mut c_char {
    if state.is_null() || method.is_null() { return std::ptr::null_mut(); }
    let method = CStr::from_ptr(method).to_string_lossy().into_owned();
    let args = if args.is_null() { "{}".to_string() } else { unsafe { CStr::from_ptr(args) }.to_string_lossy().into_owned() };
    let out = invoke(&mut *state, &method, &args, now_ms);
    match CString::new(out) { Ok(v) => v.into_raw(), Err(_) => std::ptr::null_mut() }
}

fn ok_response(s: &UiState, transition: Option<TransitionSpec>, frame: Option<InteractionFrame>) -> String {
    match serde_json::to_value(s) {
        Ok(snapshot) => serde_json::json!({ "ok": true, "snapshot": snapshot, "transition": transition, "frame": frame }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("snapshot serialization failed: {}", e) }).to_string(),
    }
}

fn invoke(s: &mut UiState, method: &str, args: &str, now_ms: u64) -> String {
    let result: Result<String, String> = (|| {
        let v: serde_json::Value = if args.trim().is_empty() { serde_json::json!({}) } else { serde_json::from_str(args).map_err(|e| e.to_string())? };
        let str_arg = |key: &str| v[key].as_str().ok_or_else(|| format!("{} is required", key)).map(str::to_string);
        match method {
            "match_package" => { let t = s.match_package().map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "begin_match" => { let t = s.begin_match(now_ms).map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "begin_download" => { let t = s.begin_download().map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "download_progress" => {
                s.set_download_progress(v["done"].as_u64().ok_or("done is required")?, v["total"].as_u64().ok_or("total is required")?, v["speed_bps"].as_f64().ok_or("speed_bps is required")?).map_err(str::to_string)?;
                Ok(ok_response(s, None, None))
            }
            "download_status" => { s.set_download_status(str_arg("status")?).map_err(str::to_string)?; Ok(ok_response(s, None, None)) }
            "download_complete" => {
                s.complete_download(str_arg("title")?, str_arg("detail")?, v["kernel"].as_str().map(str::to_string), now_ms).map_err(str::to_string)?;
                Ok(ok_response(s, None, None))
            }
            "download_fail" => { s.fail_download(str_arg("error")?).map_err(str::to_string)?; Ok(ok_response(s, None, None)) }
            "dismiss_download" => { let t = s.dismiss_download(now_ms).map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "reset_download" => { s.reset_download().map_err(str::to_string)?; Ok(ok_response(s, None, None)) }
            "toast" => { let t = s.show_toast(str_arg("text")?, now_ms).map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "manager_page" => {
                // 先判范围再转换：u64 as u8 会把 256/257 截成合法页 0/1，越界请求被静默接受。
                let page = u8::try_from(v["page"].as_u64().ok_or("page is required")?)
                    .map_err(|_| "unknown manager page".to_string())?;
                s.set_manager_page(page).map_err(str::to_string)?;
                Ok(ok_response(s, Some(PAGE_ENTER), None))
            }
            "set_reduced_motion" => {
                s.set_reduced_motion(v["reduced"].as_bool().ok_or("reduced is required")?);
                Ok(ok_response(s, None, None))
            }
            "tick" => { let t = s.tick(now_ms); Ok(ok_response(s, t, None)) }
            "tab" => {
                let value: Tab = serde_json::from_value(v["tab"].clone()).map_err(|e| e.to_string())?;
                let frame = s.enter_tab(value).map_err(str::to_string)?;
                Ok(ok_response(s, Some(frame.navigation_indicator), Some(frame)))
            }
            "sheet_open" => {
                let value: Sheet = serde_json::from_value(v["sheet"].clone()).map_err(|e| e.to_string())?;
                let t = s.open_sheet(value).map_err(str::to_string)?;
                Ok(ok_response(s, Some(t), None))
            }
            "sheet_close" => { let t = s.close_sheet().map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "set_dark" => { let t = s.set_dark(v["dark"].as_bool().ok_or("dark is required")?).map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "set_safe_mode" => { let t = s.set_safe_mode(v["safe"].as_bool().ok_or("safe is required")?).map_err(str::to_string)?; Ok(ok_response(s, Some(t), None)) }
            "restore" => {
                let restored = UiState::load(str_arg("json")?.as_str())?;
                *s = restored;
                Ok(ok_response(s, None, None))
            }
            _ => Err(format!("unknown method: {}", method)),
        }
    })();
    result.unwrap_or_else(|e| serde_json::json!({ "ok": false, "error": e }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn download_to_complete(s: &mut UiState) {
        s.match_package().unwrap();
        s.begin_download().unwrap();
        s.set_download_progress(10, 100, 1.0).unwrap();
        s.complete_download("boot.img".into(), "96 MB".into(), None, 1_000).unwrap();
    }

    #[test]
    fn tab_change_keeps_dismissed_download_hidden() {
        let mut s = UiState::new();
        download_to_complete(&mut s);
        s.dismiss_download(1_500).unwrap();
        let frame = s.enter_tab(Tab::Find).unwrap();
        assert!(frame.retain_download);
        assert_eq!(frame.target_visibility, TargetVisibility::KeepHidden);
        assert_eq!(s.download.phase, DownloadPhase::Dismissed);
        assert!(s.enter_tab(Tab::Find).is_err());
    }

    #[test]
    fn progress_is_monotonic_and_complete_holds_then_dismisses() {
        let mut s = UiState::new();
        s.match_package().unwrap();
        s.begin_download().unwrap();
        s.set_download_progress(10, 100, 1.0).unwrap();
        assert!(s.set_download_progress(9, 100, 1.0).is_err());
        s.set_download_progress(100, 100, 0.0).unwrap();
        s.complete_download("boot.img".into(), "96 MB".into(), None, 1_000).unwrap();
        assert!(s.tick(1_000 + DOWNLOAD_COMPLETE_HOLD_MS - 1).is_none());
        assert_eq!(s.tick(1_000 + DOWNLOAD_COMPLETE_HOLD_MS), Some(BUTTON_EXIT));
        assert_eq!(s.download.phase, DownloadPhase::Dismissed);
        assert!(!s.download.vanished);
        let exit_at = 1_000 + DOWNLOAD_COMPLETE_HOLD_MS;
        assert!(s.tick(exit_at + DOWNLOAD_EXIT_MS - 1).is_none());
        s.tick(exit_at + DOWNLOAD_EXIT_MS);
        assert!(s.download.vanished);
    }

    #[test]
    fn failed_download_can_be_retried() {
        let mut s = UiState::new();
        s.match_package().unwrap();
        s.begin_download().unwrap();
        s.fail_download("cdn timeout".into()).unwrap();
        assert_eq!(s.begin_download().unwrap(), BUTTON_ENTER);
        assert_eq!(s.download.phase, DownloadPhase::Running);
        s.fail_download("cdn timeout".into()).unwrap();
        s.reset_download().unwrap();
        assert!(!s.download.matched);
        s.match_package().unwrap();
        assert!(s.begin_download().is_ok());
    }

    #[test]
    fn matching_ring_finishes_on_the_clock_and_raises_toast() {
        let mut s = UiState::new();
        assert_eq!(s.begin_match(1_000).unwrap(), MATCH_RING);
        assert!(s.download.matching);
        assert!(!s.download.matched);
        assert!(s.begin_match(1_100).is_err());
        assert!(s.begin_download().is_err());
        assert!(s.tick(1_000 + MATCHING_MS - 1).is_none());
        assert_eq!(s.tick(1_000 + MATCHING_MS), Some(RESULT_MORPH));
        assert!(s.download.matched);
        assert!(!s.download.matching);
        assert_eq!(s.toast, MATCH_TOAST);
        assert!(s.begin_match(2_000).is_err());
    }

    #[test]
    fn toast_auto_hides_after_the_hold() {
        let mut s = UiState::new();
        assert_eq!(s.show_toast("开始下载 boot.img".into(), 100).unwrap(), TOAST_ENTER);
        assert!(s.show_toast("   ".into(), 120).is_err());
        assert!(s.tick(100 + TOAST_HOLD_MS - 1).is_none());
        assert_eq!(s.tick(100 + TOAST_HOLD_MS), Some(TOAST_EXIT));
        assert!(s.toast.is_empty());
        assert!(s.toast_at_ms.is_none());
    }

    #[test]
    fn manager_page_survives_sheet_close_and_tab_change() {
        let mut s = UiState::new();
        s.open_sheet(Sheet::Manager).unwrap();
        s.set_manager_page(1).unwrap();
        s.close_sheet().unwrap();
        s.enter_tab(Tab::Thanks).unwrap();
        s.enter_tab(Tab::Home).unwrap();
        assert_eq!(s.manager_page, 1);
        assert!(s.set_manager_page(2).is_err());
    }

    #[test]
    fn timing_constants_match_the_web_baseline() {
        assert_eq!(PAGE_ENTER.duration_ms, 350);
        assert_eq!(PAGE_ENTER.easing, EASE_PAGE);
        assert_eq!(TAB_INDICATOR.duration_ms, 400);
        assert_eq!(TAB_INDICATOR.easing, EASE_INDICATOR);
        assert_eq!(BUTTON_ENTER.duration_ms, 560);
        assert_eq!(BUTTON_ENTER.easing, EASE_CAPSULE);
        assert_eq!(BUTTON_EXIT.duration_ms, 620);
        assert_eq!(BUTTON_EXIT.easing, EASE_CAPSULE);
        assert_eq!(SHEET_EXIT.duration_ms, 210);
        assert_eq!(SHEET_EXIT.easing, EASE_FAST_OUT_LINEAR_IN);
        assert_eq!(SHEET_ENTER.spring, Some(SpringSpec { damping_ratio: 0.80, stiffness: 420.0 }));
        assert_eq!(SHEET_ENTER.fade_ms, 130);
        assert_eq!(DOWNLOAD_COMPLETE_HOLD_MS, 1300);
        assert_eq!(DOWNLOAD_EXIT_MS, 620);
        assert_eq!(MATCH_RING.duration_ms, 1100);
        assert_eq!(MATCH_RING.easing, EASE_STANDARD);
        assert_eq!(MATCHING_MS, 1250);
        assert_eq!(RESULT_MORPH.duration_ms, 580);
        assert_eq!(RESULT_MORPH.fade_ms, 400);
        assert_eq!(DLGO_ENTER.duration_ms, 500);
        assert_eq!(DLGO_ENTER.delay_ms, 480);
        assert_eq!(DLGO_ENTER.easing, EASE_POP);
        assert_eq!(PROGRESS_BAR.duration_ms, 250);
        assert_eq!(TOAST_HOLD_MS, 1800);
    }

    #[test]
    fn state_round_trip_preserves_render_identity() {
        let mut s = UiState::new();
        s.enter_tab(Tab::Find).unwrap();
        s.open_sheet(Sheet::Log).unwrap();
        s.begin_match(42).unwrap();
        s.show_toast("hi".into(), 42).unwrap();
        s.set_manager_page(1).unwrap();
        s.set_reduced_motion(true);
        let restored = UiState::load(&s.snapshot()).unwrap();
        assert_eq!(s, restored);
    }

    #[test]
    fn invoke_returns_unified_envelope() {
        let mut s = UiState::new();
        let out = invoke(&mut s, "match_package", "{}", 0);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], serde_json::Value::Bool(true));
        assert_eq!(v["snapshot"]["download"]["matched"], serde_json::Value::Bool(true));
        assert_eq!(invoke(&mut s, "manager_page", "{\"page\":257}", 0).contains("\"ok\":false"), true);
        let bad = invoke(&mut s, "nope", "{}", 0);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&bad).unwrap()["ok"], serde_json::Value::Bool(false));
    }
}
