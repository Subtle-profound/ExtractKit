
impl Paint {
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, r: f32, fill: &str, stroke: &str, sw: f32, a: f32) {
        if a <= 0.001 || w <= 0.0 || h <= 0.0 { return; }
        self.nodes.push(json!({"t":"rect","x":x,"y":y,"w":w,"h":h,"r":r,"fill":fill,"stroke":stroke,"sw":sw,"a":a*self.alpha,"layer":self.layer,"ct":self.clip_top,"cb":self.clip_bottom}));
    }
    fn circle(&mut self, cx: f32, cy: f32, r: f32, fill: &str, stroke: &str, sw: f32, a: f32) {
        self.nodes.push(json!({"t":"circle","cx":cx,"cy":cy,"r":r,"fill":fill,"stroke":stroke,"sw":sw,"a":a*self.alpha,"layer":self.layer,"ct":self.clip_top,"cb":self.clip_bottom}));
    }
    fn line(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, color: &str, sw: f32, a: f32) {
        self.nodes.push(json!({"t":"line","x1":x1,"y1":y1,"x2":x2,"y2":y2,"fill":color,"sw":sw,"a":a*self.alpha,"layer":self.layer,"ct":self.clip_top,"cb":self.clip_bottom}));
    }
    fn text(&mut self, x: f32, y: f32, w: f32, h: f32, s: &str, size: f32, color: &str, bold: bool, align: u8) {
        if s.is_empty() { return; }
        self.nodes.push(json!({"t":"text","x":x,"y":y,"w":w,"h":h,"text":s,"size":size,"fill":color,"bold":bold,"align":align,"a":self.alpha,"layer":self.layer,"ct":self.clip_top,"cb":self.clip_bottom}));
    }
}

use crate::{Tab, Sheet};
use serde_json::{json, Value};
use std::sync::{Mutex, OnceLock};
static SCENE: OnceLock<Mutex<Scene>> = OnceLock::new();

#[derive(Clone, Debug)]
struct Hit { id: String, x: f32, y: f32, w: f32, h: f32 }
struct Paint { w: f32, h: f32, nodes: Vec<Value>, hits: Vec<Hit>, layer: u8, alpha: f32, clip_top: f32, clip_bottom: f32 }

struct Scene {
    w: f32, h: f32, tab: Tab, sheet: Option<Sheet>, dark: bool, reduced: bool,
    scroll: f32, scroll_target: f32, max_scroll: f32, sheet_scroll: f32, sheet_max_scroll: f32,
    scroll_from: f32, hold_since: u64, page_since: u64, nav_since: u64, sheet_since: u64,
    from_tab: Tab, now: u64, ptr: Option<(Option<Hit>, f32, f32, u64, bool)>, hits: Vec<Hit>,
    data: Value, commands: Vec<Value>, content_bottom: f32, last_y: f32, page_scroll: f32, max_page_scroll: f32,
    sheet_close: Option<(Sheet, u64)>, theme_since: u64, prev_dark: bool,
    active_dl: Vec<u64>, dl_since: u64, sheet_scroll_target: f32,
    legal: bool, legal_since: u64, legal_scroll: f32, legal_scroll_max: f32, legal_slider: f32,
    legal_rail: (f32, f32, f32, f32), legal_confirm_since: Option<u64>, legal_notified: bool,
}
impl Scene {
    fn new() -> Self { Self {
        w: 412.0, h: 915.0, tab: Tab::Home, sheet: None, dark: false, reduced: false,
        scroll: 0.0, scroll_target: 0.0, max_scroll: 0.0, sheet_scroll: 0.0, sheet_max_scroll: 0.0,
        scroll_from: 0.0, hold_since: 0, page_since: 0, nav_since: 0, sheet_since: 0,
        from_tab: Tab::Home, now: 0, ptr: None, hits: Vec::new(), data: json!({}), commands: Vec::new(),
        content_bottom: 0.0, last_y: 0.0, page_scroll: 0.0, max_page_scroll: 0.0,
        sheet_close: None, theme_since: 0, prev_dark: false,
        active_dl: Vec::new(), dl_since: 0, sheet_scroll_target: 0.0,
        legal: false, legal_since: 0, legal_scroll: 0.0, legal_scroll_max: 0.0, legal_slider: 0.0,
        legal_rail: (0.0, 0.0, 0.0, 0.0), legal_confirm_since: None, legal_notified: false,
    } }
    fn hex(&self, dark: &str, light: &str) -> String { if self.dark { dark.into() } else { light.into() } }
    fn ink(&self) -> String { self.hex("#F3F7FF", "#101A2E") }
    fn sub(&self) -> String { self.hex("#A9B8D4", "#5B6B85") }
    fn faint(&self) -> String { self.hex("#7B8CAB", "#8A96AA") }
    fn accent(&self) -> String { self.hex("#7CD8FF", "#1F6FEB") }
    fn accent_soft(&self) -> String { self.hex("#267CD8FF", "#1A1F6FEB") }
    fn line(&self) -> String { self.hex("#1FFFFFFF", "#12101830") }
    fn card(&self) -> String { self.hex("#D91A263D", "#E8FFFFFF") }
    fn card_stroke(&self) -> String { self.hex("#30FFFFFF", "#C7FFFFFF") }
    fn good(&self) -> String { self.hex("#6EE7B7", "#059669") }
    fn bad(&self) -> String { self.hex("#FDA4AF", "#DC2626") }
    fn warn(&self) -> String { self.hex("#FCD34D", "#B45309") }
}

impl Scene {
    fn act(&mut self, id: &str) {
        if id == "close_sheet" || id == "backdrop" {
            if let Some(s) = self.sheet.take() { self.sheet_close = Some((s, self.now)); }
            self.ptr = None;
            self.commands.push(json!({"type":"close_sheet"}));
        } else if let Some(rest) = id.strip_prefix("tab:") {
            let t = match rest { "calibration" => Tab::Calibration, "find" => Tab::Find, "thanks" => Tab::Thanks, _ => Tab::Home };
            if t != self.tab { self.from_tab = self.tab; self.tab = t; self.page_since = self.now; self.nav_since = self.now; self.page_scroll = 0.0; self.scroll = 0.0; self.scroll_target = 0.0; self.scroll_from = 0.0; self.data["tab"] = json!(rest); }
            self.commands.push(json!({"type":"select_tab","id":rest}));
        } else if let Some(rest) = id.strip_prefix("sheet:") {
            let sheet = match rest { "backend" => Some(Sheet::Backend), "manager" => Some(Sheet::Manager), "log" => Some(Sheet::Log), "support" => Some(Sheet::Support), "kernel" => Some(Sheet::Kernel), "loader" => Some(Sheet::Loader), _ => None };
            if sheet != self.sheet { if sheet.is_some() { self.sheet_since = self.now; } else if let Some(s) = self.sheet { self.sheet_close = Some((s, self.now)); } self.sheet = sheet; }
            self.sheet_scroll = 0.0; self.sheet_scroll_target = 0.0;
            if sheet.is_some() { self.ptr = None; }
            if let Some(s) = sheet { self.commands.push(json!({"type":"open_sheet","id":rest})); } else { self.commands.push(json!({"type":"close_sheet"})); }
        } else if id != "scroll" && id != "sheet:scroll" {
            self.commands.push(json!({"type":"tap","id":id}));
        }
    }
}

impl Scene {
    fn s(&self, key: &str) -> String { self.data[key].as_str().unwrap_or("").to_string() }
    fn b(&self, key: &str) -> bool { self.data[key].as_bool().unwrap_or(false) }
    fn tap(&self, hits: &mut Vec<Hit>, id: &str, x: f32, y: f32, w: f32, h: f32) { if !id.is_empty() { hits.push(Hit { id: id.into(), x, y, w, h }); } }
    fn button(&self, hits: &mut Vec<Hit>, p: &mut Paint, id: &str, label: &str, x: f32, y: f32, w: f32, h: f32, primary: bool) {
        if id.is_empty() { let a = 0.42; p.rect(x, y, w, h, 18.0, &self.card(), &self.card_stroke(), 0.8, a); p.text(x, y + (h - 22.0) / 2.0, w, 24.0, label, 15.0, &self.faint(), true, 1); return; }
        let pressed = self.ptr.as_ref().and_then(|q| q.0.as_ref()).map(|z| z.id == id).unwrap_or(false);
        let (fill, stroke, txt) = if primary { (self.accent(), self.accent(), self.hex("#041322", "#FFFFFF")) } else { (self.hex("#22FFFFFF", "#D6FFFFFF"), self.hex("#44FFFFFF", "#E0FFFFFF"), self.ink()) };
        p.rect(x, y, w, h, 18.0, &fill, &stroke, 0.8, if pressed { 0.72 } else { 1.0 });
        p.text(x, y + (h - 22.0) / 2.0, w, 24.0, label, 15.0, &txt, true, 1);
        if !id.is_empty() { self.tap(hits, id, x, y, w, h); }
    }
    fn panel(&self, p: &mut Paint, x: f32, y: f32, w: f32, h: f32, r: f32) { p.rect(x, y, w, h, r, &self.card(), &self.card_stroke(), 0.9, 1.0); }
    fn kicker(&self, p: &mut Paint, s: &str, y: f32) { p.text(22.0, y, self.w - 44.0, 18.0, s, 11.5, &self.accent(), true, 0); }
    fn heading(&self, p: &mut Paint, s: &str, y: f32) { p.text(22.0, y, self.w - 44.0, 42.0, s, 30.0, &self.ink(), true, 0); }
    fn heading_pair(&self, p: &mut Paint, kicker: &str, title: &str, y: f32) { self.kicker(p, kicker, y); self.heading(p, title, y + 20.0); }
    fn chip(&self, p: &mut Paint, s: &str, x: f32, y: f32, color: &str) {
        if s.is_empty() { return; }
        let cw = (s.chars().count() as f32 * 12.2 + 22.0).min(self.w - x - 22.0).max(44.0);
        p.rect(x, y, cw, 26.0, 13.0, &self.accent_soft(), "", 0.0, 0.9);
        p.text(x + 9.0, y + 4.0, cw - 18.0, 20.0, s, 11.5, color, true, 0);
    }
    fn toggle_row(&self, hits: &mut Vec<Hit>, p: &mut Paint, id: &str, label: &str, desc: &str, on: bool, x: f32, y: f32, w: f32) {
        p.text(x + 16.0, y + 10.0, w - 96.0, 22.0, label, 14.0, &self.ink(), true, 0);
        p.text(x + 16.0, y + 34.0, w - 96.0, 36.0, desc, 11.0, &self.sub(), false, 0);
        self.toggle(p, on, x + w - 60.0, y + 22.0);
        self.tap(hits, id, x, y, w, 76.0);
    }
    fn toggle(&self, p: &mut Paint, on: bool, x: f32, y: f32) {
        let fill = if on { self.accent() } else { self.hex("#44808FA8", "#30526484") };
        p.rect(x, y, 44.0, 26.0, 13.0, &fill, "", 0.0, 1.0);
        p.circle(if on { x + 31.0 } else { x + 13.0 }, y + 13.0, 10.0, "#FFFFFF", "", 0.0, 1.0);
    }
    fn row(&self, hits: &mut Vec<Hit>, p: &mut Paint, id: Option<&str>, label: &str, value: &str, x: f32, y: f32, w: f32) {
        p.text(x + 16.0, y + 9.0, 106.0, 22.0, label, 14.0, &self.ink(), true, 0);
        p.text(x + 112.0, y + 10.0, w - 158.0, 22.0, value, 12.0, &self.sub(), false, 2);
        if let Some(id) = id { p.text(x + w - 26.0, y + 6.0, 18.0, 24.0, "›", 18.0, &self.faint(), true, 1); self.tap(hits, id, x, y, w, 40.0); }
        p.line(x + 16.0, y + 39.0, x + w - 16.0, y + 39.0, &self.line(), 1.0, 1.0);
    }
    fn stat_grid(&self, p: &mut Paint, items: &[(&str, &str)], x: f32, y: f32, w: f32) {
        let cols = if x < 10.0 { 2 } else { 2 }; let cw = (w - (cols as f32 - 1.0) * 10.0) / cols as f32;
        for (i, (label, value)) in items.iter().enumerate() {
            let cx = x + (i % cols) as f32 * (cw + 10.0);
            let cy = y + (i / cols) as f32 * 78.0;
            self.panel(p, cx, cy, cw, 70.0, 20.0);
            p.text(cx + 14.0, cy + 10.0, cw - 28.0, 18.0, label, 11.0, &self.sub(), false, 0);
            p.text(cx + 14.0, cy + 34.0, cw - 28.0, 24.0, value, 15.0, &self.ink(), true, 0);
        }
    }
    fn label_value(&self, p: &mut Paint, label: &str, value: &str, x: f32, y: f32, w: f32) {
        p.text(x, y, w, 20.0, label, 11.0, &self.sub(), false, 0);
        p.text(x, y + 24.0, w, 28.0, value, 17.0, &self.ink(), true, 0);
    }
}

impl Scene {
    fn home_page(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, y: f32) {
        let mut hits = hits;
        let m = 22.0; let cw = self.w - m * 2.0;
        self.kicker(p, "ANDROID ROOT WORKSPACE", y + 4.0);
        self.heading(p, "ExtractKit", y + 22.0);
        p.text(m, y + 70.0, cw, 20.0, &format!("v{}  ·  内核 {}", self.s("version"), self.s("kernel_short")), 12.5, &self.sub(), false, 0);
        let mut cy = y + 104.0;
        self.panel(p, m, cy, cw, 184.0, 28.0);
        p.circle(m + 31.0, cy + 35.0, 5.5, &(if self.b("ready") { self.good() } else { self.warn() }), "", 0.0, 1.0);
        p.text(m + 46.0, cy + 21.0, cw - 114.0, 24.0, &self.s("root_title"), 17.0, &self.ink(), true, 0);
        p.text(m + 46.0, cy + 49.0, cw - 68.0, 38.0, &self.s("root_detail"), 12.0, &self.sub(), false, 0);
        p.line(m + 16.0, cy + 94.0, m + cw - 16.0, cy + 94.0, &self.line(), 1.0, 1.0);
        p.text(m + 16.0, cy + 105.0, cw - 32.0, 22.0, &self.s("banner_title"), 13.5, &self.ink(), true, 0);
        let bs = self.s("banner_sub");
        if !bs.is_empty() { p.text(m + 16.0, cy + 127.0, cw - 32.0, 18.0, &bs, 11.5, &self.sub(), false, 0); }
        p.text(m + 16.0, cy + 155.0, cw - 46.0, 20.0, &format!("{}  ·  {}", self.s("chain_label"), self.s("stage_label")), 11.0, &self.sub(), false, 0);
        if !self.s("banner_action_text").is_empty() {
            self.tap(hits, "banner", m, cy + 94.0, cw, 66.0);
            p.text(m + cw - 90.0, cy + 146.0, 74.0, 22.0, "›", 18.0, &self.accent(), true, 2);
        }
        cy += 202.0;
        p.text(m + 4.0, cy, cw, 20.0, "环境配置", 11.5, &self.sub(), true, 0);
        cy += 26.0;
        self.panel(p, m, cy, cw, 204.0, 22.0);
        let mut hh = Vec::new();
        self.row(&mut hits, p, Some("sheet:backend"), "漏洞链", &self.s("chain_label"), m, cy, cw);
        self.row(&mut hits, p, None, "内核与工具", &self.s("kernel_short"), m, cy + 40.0, cw);
        self.row(&mut hits, p, Some("sheet:manager"), "管理器", &self.s("manager_label"), m, cy + 80.0, cw);
        self.row(&mut hits, p, Some("sheet:loader"), "装载器", &self.s("loader_label"), m, cy + 120.0, cw);
        self.row(&mut hits, p, Some("sheet:support"), "支持与致谢", "反馈 · 校验码", m, cy + 160.0, cw);
        self.hits.extend(hh);
        cy += 222.0;
        p.text(m + 4.0, cy, cw, 20.0, &format!("运行状态  ·  {}", self.s("record_status")), 11.5, &self.sub(), true, 0);
        cy += 26.0;
        self.panel(p, m, cy, cw, 116.0, 22.0);
        p.text(m + 18.0, cy + 14.0, cw - 36.0, 24.0, &self.s("last_result_title"), 14.0, &self.ink(), true, 0);
        let details = self.s("last_result_detail");
        p.text(m + 18.0, cy + 46.0, cw - 36.0, 58.0, if details.is_empty() { "点击开始提权后，运行结论会显示在这里" } else { &details }, 12.0, &self.sub(), false, 0);
        if !details.is_empty() { self.tap(hits, "sheet:log", m, cy, cw, 116.0); }
        cy += 134.0;
        self.toggle_row(hits, p, "safe_mode", "安全模式", "禁用风险探测步骤，先观察再执行", self.b("safe_mode"), m, cy, cw);
        cy += 62.0;
        let bw = (cw - 12.0) / 2.0;
        let busy = self.b("busy");
        self.button(hits, p, if busy { "" } else { "run" }, if busy { "正在运行…" } else { "开始提权" }, m, cy, bw, 48.0, true);
        self.button(hits, p, "sheet:log", "运行日志", m + bw + 12.0, cy, bw, 48.0, false);
        self.content_bottom = cy + 48.0 + 24.0;
    }
    fn section_card(&self, p: &mut Paint, title: &str, value: &str, x: f32, y: f32, w: f32, ok: bool) {
        self.panel(p, x, y, w, 54.0, 16.0);
        p.circle(x + 19.0, y + 27.0, 4.5, &(if ok { self.good() } else { self.faint() }), "", 0.0, 1.0);
        p.text(x + 32.0, y + 10.0, w - 100.0, 20.0, title, 12.0, &self.sub(), false, 0);
        p.text(x + 32.0, y + 28.0, w - 46.0, 20.0, value, 12.0, &self.ink(), true, 0);
    }
    fn calib_page(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, y: f32) {
        let m = 22.0; let cw = self.w - 44.0;
        self.heading_pair(p, "CALIBRATION", "本机内核标定", y);
        p.text(m, y + 69.0, cw, 40.0, "选择 boot 镜像，解析符号并生成 profile。随包已适配的内核可直接使用；现场标定的结果优先。", 12.0, &self.sub(), false, 0);
        let mut cy = y + 114.0;
        self.panel(p, m, cy, cw, 154.0, 24.0);
        self.label_value(p, "解析内核", &self.s("c_kernel"), m + 16.0, cy + 13.0, cw - 32.0);
        self.label_value(p, "符号与 BTF", &format!("{}  ·  {}", self.s("c_syms"), self.s("c_btf")), m + 16.0, cy + 66.0, cw - 32.0);
        p.text(m + 16.0, cy + 118.0, cw - 32.0, 26.0, if self.b("c_ready") { "已生成本机标定，可在找包页保存或分享" } else { "尚未标定 —— 可在下方选择镜像" }, 11.0, &if self.b("c_ready") { self.good() } else { self.sub() }, false, 0);
        cy += 172.0;
        let half = (cw - 10.0) / 2.0;
        self.button(hits, p, "c_pick", if self.b("c_busy") { "正在解析…" } else { "选择 boot 镜像" }, m, cy, half, 46.0, true);
        self.button(hits, p, "c_import", "导入 profile", m + half + 10.0, cy, half, 46.0, false);
        cy += 58.0;
        let save_on = self.b("c_ready"); self.button(hits, p, if save_on { "c_save" } else { "" }, "保存标定", m, cy, half, 44.0, false);
        self.button(hits, p, if save_on { "c_share" } else { "" }, "分享结果", m + half + 10.0, cy, half, 44.0, false);
        cy += 66.0;
        let verdict = self.s("c_verdict");
        if !verdict.is_empty() {
            let vh = 25.0 * verdict.chars().count().div_ceil(28) as f32 + 28.0;
            self.panel(p, m, cy, cw, vh, 18.0);
            p.text(m + 16.0, cy + 12.0, cw - 32.0, vh - 18.0, &verdict, 12.0, &(if self.b("c_verdict_ok") { self.good() } else { self.warn() }), true, 0);
            cy += vh + 16.0;
        }
        let rows = self.data["c_rows"].as_array().cloned().unwrap_or_default();
        if !rows.is_empty() {
            p.text(m + 4.0, cy, cw, 20.0, "五条链的可用性结论", 11.5, &self.sub(), true, 0);
            cy += 26.0;
            for row in &rows {
                let name = row[0].as_str().unwrap_or(""); let value = row[1].as_str().unwrap_or("");
                self.section_card(p, name, value, m, cy, cw, value.starts_with('✓'));
                cy += 60.0;
            }
        }
        let detail = self.s("c_message");
        if !detail.is_empty() {
            p.text(m + 4.0, cy, cw, 18.0, &detail, 11.5, &self.sub(), false, 0);
            cy += 24.0;
        }
        let log = self.s("c_log");
        if !log.is_empty() {
            p.text(m + 4.0, cy, cw, 20.0, "解析日志", 11.5, &self.sub(), true, 0);
            cy += 24.0;
            let lh = (log.lines().count().min(16) as f32 * 18.0 + 28.0).max(70.0).min(310.0);
            self.panel(p, m, cy, cw, lh, 18.0);
            let mut yy = cy + 14.0;
            for line in log.lines().take(16) { p.text(m + 14.0, yy, cw - 28.0, 18.0, line, 10.5, &self.sub(), false, 0); yy += 18.0; }
            cy += lh + 20.0;
        }
        self.content_bottom = cy;
    }
    fn download_capsule(&self, p: &mut Paint, hits: &mut Vec<Hit>, id: &str, x: f32, y: f32, w: f32, primary: bool) {
        let d = &self.data[id];
        if !d["active"].as_bool().unwrap_or(false) { return; }
        // Width is animated from the trigger button; one action is drawn at a time.
        let enter = prog(self.now, self.dl_since, 560, self.reduced);
        let sc = ease_out(enter); let cw = 42.0 + (w - 42.0) * sc; let cx = x + (w - cw) / 2.0;
        let running = d["running"].as_bool().unwrap_or(false); let error = d["error"].as_str().unwrap_or("");
        let done = d["complete"].as_bool().unwrap_or(false);
        let fill = if primary { self.accent() } else { self.card() }; let stroke = if primary { self.accent() } else { self.card_stroke() };
        p.rect(cx, y, cw, 56.0, 28.0, &fill, &stroke, 0.9, 1.0);
        let icon = if done { "✓" } else if !error.is_empty() { "×" } else { "↓" };
        let tx = self.hex("#061526", "#FFFFFF");
        let accent = self.accent(); let ink = self.ink(); let sub = self.sub(); let progress_color = self.hex("#041322", "#FFFFFF");
        p.text(cx + 5.0, y + 15.0, 30.0, 26.0, icon, 18.0, if primary { &tx } else { &accent }, true, 1);
        if sc > 0.72 {
            let label = if running { d["status"].as_str().unwrap_or("下载中…") }
                else if done { d["title"].as_str().unwrap_or("下载完成") }
                else if !error.is_empty() { error } else { "重新下载" };
            p.text(cx + 37.0, y + 10.0, (cw - 67.0).max(1.0), 22.0, label, 12.5, if primary { &tx } else { &ink }, true, 0);
            let progress = d["progress"].as_f64().unwrap_or(0.0).clamp(0.0, 100.0) as f32;
            let detail = d["detail"].as_str().unwrap_or("");
            p.text(cx + 37.0, y + 31.0, cw - 52.0, 18.0, &format!("{:.0}% · {}", progress, detail), 10.5, if primary { &tx } else { &sub }, false, 0);
            if running {
                let track_x = cx + 37.0; let track_y = y + 47.0; let tw = cw - 53.0;
                p.rect(track_x, track_y, tw, 3.0, 1.5, &self.hex("#33000040", "#30101830"), "", 0.0, 0.8);
                p.rect(track_x, track_y, tw * progress / 100.0, 3.0, 1.5, if primary { &progress_color } else { &accent }, "", 0.0, 1.0);
            }
        }
        let hold = if error.is_empty() && !done && !running { "" } else { "" };
        let _ = hold;
        self.tap(hits, if done { "dl_dismiss" } else if !error.is_empty() && !running { "dl_retry" } else if running { "" } else { id }, cx, y, cw, 56.0);
    }
    fn find_page(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, y: f32) {
        let m = 22.0; let cw = self.w - 44.0;
        self.heading_pair(p, "PACKAGE FINDER", "内核匹配与下载", y);
        p.text(m, y + 68.0, cw, 22.0, &format!("内核 · {}", self.s("kernel")), 12.0, &self.sub(), false, 0);
        let mut cy = y + 106.0;
        self.panel(p, m, cy, cw, 198.0, 26.0);
        let matched = self.b("f_matched");
        p.text(m + 18.0, cy + 16.0, cw - 36.0, 22.0, if matched { "找到适配的官方包" } else { "全量包匹配" }, 16.0, &self.ink(), true, 0);
        if matched {
            self.label_value(p, "系统版本", &format!("{}  ·  {}", self.s("f_version"), self.s("f_model")), m + 18.0, cy + 48.0, cw - 36.0);
            self.label_value(p, "版本号 / 补丁", &format!("{}  ·  {}", self.s("f_id"), self.s("f_patch")), m + 18.0, cy + 94.0, cw - 36.0);
            p.text(m + cw - 118.0, cy + 52.0, 100.0, 22.0, &self.s("f_size"), 16.0, &self.accent(), true, 2);
        } else {
            p.text(m + 18.0, cy + 48.0, cw - 36.0, 22.0, "本机内核暂无已录入的全量包记录", 12.0, &self.sub(), false, 0);
            p.text(m + 18.0, cy + 77.0, cw - 36.0, 22.0, "boot 镜像可单独下载；全量包可手动选择", 11.0, &self.sub(), false, 0);
        }
        let two = matched; let half = (cw - 12.0) / 2.0;
        if !self.b("f_full_active") {
            self.button(hits, p, if matched { "f_match" } else { "" }, if self.b("f_matching") { "正在匹配…" } else if matched { "匹配全量包" } else { "" }, m + 14.0, cy + 138.0, half - 4.0, 44.0, false);
        } else {
            self.download_capsule(p, hits, "full_ota", m + 14.0, cy + 135.0, if two { half - 4.0 } else { cw - 28.0 }, matched);
        }
        if two {
            self.download_capsule(p, hits, "boot_img", m + 18.0 + half, cy + 135.0, half - 4.0, false);
        }
        cy += 216.0;
        if two && !self.b("f_boot_active") {
            self.button(hits, p, "f_boot", "下载 boot.img", m, cy, cw, 46.0, false);
            cy += 58.0;
        }
        p.text(m + 4.0, cy, cw, 20.0, "下载与使用", 11.5, &self.sub(), true, 0);
        cy += 26.0;
        self.panel(p, m, cy, cw, 104.0, 20.0);
        p.text(m + 16.0, cy + 15.0, cw - 32.0, 20.0, "官方包下载到本机后，可在对应目录中查看", 12.0, &self.ink(), true, 0);
        p.text(m + 16.0, cy + 43.0, cw - 32.0, 44.0, "请保持足够的可用空间。取消或失败后，可再次点击按钮重试。", 11.5, &self.sub(), false, 0);
        self.content_bottom = cy + 108.0;
    }
    fn thanks_page(&mut self, p: &mut Paint, y: f32) {
        let m = 22.0; let cw = self.w - 44.0;
        self.heading_pair(p, "CREDITS", "致谢", y);
        p.text(m, y + 70.0, cw, 44.0, "感谢每一位漏洞研究者、开源项目维护者和参与测试的朋友。", 12.5, &self.sub(), false, 0);
        let mut cy = y + 112.0;
        let credits = [("Android Kernel / SELinux", "内核与安全子系统研究"), ("AOSP / Rust / Kotlin", "系统与界面工具链"), ("ExtractKit Contributors", "漏洞链验证、适配与反馈")];
        for (title, detail) in credits {
            self.panel(p, m, cy, cw, 84.0, 20.0);
            p.circle(m + 31.0, cy + 30.0, 15.0, &self.accent_soft(), "", 0.0, 1.0);
            p.text(m + 18.0, cy + 19.0, 26.0, 26.0, "©", 16.0, &self.accent(), true, 1);
            p.text(m + 58.0, cy + 17.0, cw - 74.0, 24.0, title, 15.0, &self.ink(), true, 0);
            p.text(m + 58.0, cy + 45.0, cw - 74.0, 22.0, detail, 12.0, &self.sub(), false, 0);
            cy += 94.0;
        }
        self.content_bottom = cy;
    }
}

impl Scene {
    fn list_row(&self, hits: &mut Vec<Hit>, p: &mut Paint, id: &str, title: &str, sub: &str, x: f32, y: f32, w: f32, selected: bool) {
        let bg = if selected { self.accent_soft() } else { self.hex("#09FFFFFF", "#08101830") }; p.rect(x, y, w, 62.0, 16.0, &bg, "", 0.0, 1.0);
        p.text(x + 13.0, y + 10.0, w - 46.0, 22.0, title, 14.0, &self.ink(), true, 0);
        if !sub.is_empty() { p.text(x + 13.0, y + 34.0, w - 46.0, 20.0, sub, 11.0, &self.sub(), false, 0); }
        if selected { p.text(x + w - 30.0, y + 17.0, 21.0, 22.0, "✓", 15.0, &self.accent(), true, 1); }
        else if !id.is_empty() { p.text(x + w - 28.0, y + 17.0, 18.0, 22.0, "›", 16.0, &self.faint(), false, 1); }
        if !id.is_empty() { self.tap(hits, id, x, y, w, 62.0); }
    }
    fn sheet_header(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, title: &str, x: f32, top: f32, w: f32) -> f32 {
        p.rect(x + w * 0.5 - 19.0, top + 10.0, 38.0, 4.0, 2.0, &self.line(), "", 0.0, 1.0);
        p.text(x + 16.0, top + 34.0, w - 78.0, 30.0, title, 19.0, &self.ink(), true, 0);
        p.circle(x + w - 34.0, top + 46.0, 15.0, &self.hex("#20FFFFFF", "#10101830"), "", 0.0, 1.0);
        p.text(x + w - 51.0, top + 36.0, 34.0, 22.0, "×", 18.0, &self.sub(), true, 1);
        self.tap(hits, "close_sheet", x + w - 58.0, top + 24.0, 52.0, 48.0);
        top + 78.0
    }
    fn draw_sheet(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, sheet: Sheet, bar_y: f32) {
        let now = self.now; let h = self.h;
        let closing = self.sheet_close.filter(|s| s.0 == sheet).map(|s| (now.saturating_sub(s.1) as f32 / 210.0).clamp(0.0, 1.0)).unwrap_or(0.0);
        let entered = prog(now, self.sheet_since, 460, self.reduced);
        let up = if closing > 0.0 { 1.0 - ease_out(closing) } else { 1.0 - ease_out(entered) };
        let dim = if closing > 0.0 { (1.0 - closing).clamp(0.0, 1.0) * 0.0 + (1.0 - closing) } else { entered };
        let edge = h - bar_y;
        let w = (self.w - 16.0).min(520.0); let x = (self.w - w) / 2.0;
        // A dismissed sheet remains only while its exit layer is painted.
        if closing > 0.0 && self.sheet.is_none() {
            // Save the exiting kind in sheet_close; sheet arg is the last kind while it is set.
            p.alpha = (1.0 - closing) * 0.72;
            p.rect(0.0, 0.0, self.w, h, 0.0, &self.hex("#90000000", "#44000000"), "", 0.0, 1.0);
            p.alpha = 1.0;
        } else {
            p.alpha = dim * 0.78;
            p.rect(0.0, 0.0, self.w, h, 0.0, &self.hex("#A0000000", "#4C101830"), "", 0.0, 1.0);
            p.alpha = 1.0;
            self.tap(hits, "backdrop", 0.0, 0.0, self.w, edge.min(bar_y - 70.0).max(26.0));
        }
        let content_h = match sheet {
            Sheet::Manager => if self.s("manager_page") == "apps" { 63.0 * (self.data["app_count"].as_u64().unwrap_or(0).min(11) as f32) + 166.0 } else { 63.0 * (self.data["installed"].as_array().map(|a| a.len()).unwrap_or(0).min(15) as f32) + 190.0 },
            Sheet::Log => (self.s("log_text").lines().count().clamp(14, 38) as f32 * 19.0 + 110.0).max(390.0),
            Sheet::Kernel => 62.0 * (self.data["kernels"].as_array().map(|a| a.len()).unwrap_or(0).min(10) as f32) + 142.0,
            Sheet::Backend => 494.0,
            Sheet::Loader => 280.0,
            Sheet::Support => 468.0,
        };
        // Backend has conditional details that are measured during painting. Use a stable generous base and cache bottom.
        let body_available = (h * 0.73 - edge + 42.0).max(300.0).min(h - 96.0);
        let height = content_h.clamp(250.0, body_available);
        let title = match sheet { Sheet::Backend => "执行链路", Sheet::Manager => if self.s("manager_page") == "apps" { "选择管理器应用" } else { "根管理器" }, Sheet::Log => "运行日志", Sheet::Support => "支持与致谢", Sheet::Kernel => &self.s("k_title"), Sheet::Loader => "更换装载器" };
        let y = edge - height + 42.0 + up * (height + 30.0);
        // sheet has its own glass layer on host; content is clipped to its animated bounds.
        p.clip_top = 0.0; p.clip_bottom = h;
        p.alpha = 1.0;
        p.clip_top = y + 75.0; p.clip_bottom = y + height - 8.0;
        p.nodes.push(json!({"t":"sheet","id":sheet_id(sheet),"x":x,"y":y,"w":w,"h":height,"r":34.0,"a":if closing > 0.0 { 1.0 - closing } else { entered },"layer":2}));
        // Clipping in rasterizer uses explicit sheet bounds; content outside panel is hidden.
        let clip = (x, y, w, height);
        let _ = clip;
        let inner = w - 28.0; let ix = x + 14.0; let mut top = y + 22.0 - self.sheet_scroll;
        top = self.sheet_header(hits, p, title, ix, top, inner);
        let viewport_bottom = y + height - 10.0;
        let front = end_viewport(y, height);
        let clipped = |yy: f32, hh: f32, p0: f32| sheet_visible(yy, hh, p0, front);
        match sheet {
            Sheet::Backend => {
                let selected = self.s("chain_kind");
                let items = [("EK53361", "CVE-2026-53361", "AF_UNIX GC 越界写 · cred 提权"), ("EK99491", "CVE-2026-99491", "tracefs 触发 · input_dev 伪造"), ("EK99235", "CVE-2026-99235", "tracefs hist 伪造事件 · 任意地址写 cred"), ("EK143204", "CVE-2026-143204", "TCP OOO-queue UAF · 32 位减法写 cred"), ("EK98260", "CVE-2026-98260", "POSIX timer / k_itimer UAF · 动态适配"), ("EK97935", "CVE-2026-97935", "tracefs hist named-trigger UAF · 精确 build 档案")];
                for (id, title, sub) in items { if clipped(top, 70.0, y) { self.list_row(hits, p, &format!("chain:{id}"), title, sub, ix, top, inner, selected == id); } top += 70.0; }
                if clipped(top, 42.0, y) { p.text(ix + 4.0, top + 8.0, inner - 8.0, 38.0, "推入所选链资产，达到 uid=0 后停手，再交所选装载器与统一 finalizer 注册管理器。", 11.0, &self.sub(), false, 0); } top += 64.0;
            }
            Sheet::Loader => {
                let mode = self.s("loader_mode");
                for (id, title, sub) in [("kopatch", "ek-loader · finit_module", "修补 ko 后由内核模块接口装载"), ("lateload", "ksud · late-load", "交给已选管理器的内核模块动态装载")] {
                    if clipped(top, 76.0, y) { self.list_row(hits, p, &format!("loader:{id}"), title, sub, ix, top, inner, mode == id); } top += 76.0;
                }
                if clipped(top, 48.0, y) { p.text(ix + 4.0, top + 10.0, inner - 8.0, 44.0, "装载器仅在所选链达到 uid=0 后启用；SELinux 是否临时切 Permissive 由链决定，不是必需窗口。", 11.0, &self.sub(), false, 0); }
            }
            Sheet::Kernel => {
                let sel = self.s("chain_kind"); let mut items: Vec<(String, String, String)> = Vec::new();
                if let Some(arr) = self.data["kernels"].as_array() {
                    for k in arr { items.push((k["title"].as_str().unwrap_or("").into(), k["detail"].as_str().unwrap_or("").into(), k["group"].as_str().unwrap_or("").into())); }
                }
                let mut group = "";
                for (title, detail, g) in &items {
                    if g != group { p.text(ix + 4.0, top + 5.0, inner - 8.0, 20.0, g, 11.0, &self.sub(), true, 0); top += 26.0; group = g; }
                    if clipped(top, 56.0, y) { p.text(ix + 8.0, top + 7.0, inner - 16.0, 22.0, title, 13.0, &self.ink(), true, 0); p.text(ix + 8.0, top + 29.0, inner - 16.0, 18.0, detail, 11.0, &self.sub(), false, 0); } top += 56.0;
                }
                if items.is_empty() && clipped(top, 60.0, y) { p.text(ix + 4.0, top + 8.0, inner - 8.0, 38.0, &format!("随包内核列表暂未找到 {} 的镜像；可在标定页从 boot.img 现场生成。", sel), 12.0, &self.sub(), false, 0); top += 60.0; }
            }
            Sheet::Log => {
                let log = self.s("log_text");
                p.rect(ix, top, inner, 32.0, 12.0, &self.hex("#09FFFFFF", "#08101830"), "", 0.0, 1.0);
                p.text(ix + 12.0, top + 6.0, inner - 24.0, 20.0, &self.s("log_file"), 11.0, &self.sub(), false, 0);
                top += 42.0;
                if log.is_empty() { if clipped(top, 44.0, y) { p.text(ix + 4.0, top + 10.0, inner - 8.0, 36.0, "还没有本轮运行记录", 13.0, &self.sub(), false, 0); } }
                for line in log.lines() {
                    let c = if line.contains("[+]") { self.good() } else if line.starts_with("[-]") || line.starts_with("!") { self.warn() } else { self.sub() };
                    if clipped(top, 19.0, y) { p.text(ix + 4.0, top, inner - 8.0, 19.0, line, 11.0, &c, false, 0); }
                    top += 19.0;
                }
                top += 12.0;
            }
            Sheet::Manager => {
                if self.s("manager_page") == "apps" {
                    let apps = self.data["apps"].as_array().cloned().unwrap_or_default();
                    let selected = self.s("manager_package");
                    if apps.is_empty() { if clipped(top, 120.0, y) { p.text(ix + 4.0, top + 8.0, inner - 8.0, 60.0, "正在读取已安装应用…\n轻触返回根管理器列表。", 12.0, &self.sub(), false, 0); } }
                    for app in &apps {
                        if top > viewport_bottom { break; }
                        let pkg = app["pkg"].as_str().unwrap_or(""); let label = app["label"].as_str().unwrap_or(pkg);
                        if sheet_visible(top, 62.0, y, viewport_bottom) {
                            let bg = if selected == pkg { self.accent_soft() } else { self.hex("#09FFFFFF", "#08101830") };
                            p.rect(ix, top, inner, 62.0, 16.0, &bg, "", 0.0, 1.0);
                            p.text(ix + 12.0, top + 9.0, inner - 90.0, 22.0, label, 14.0, &self.ink(), true, 0);
                            p.text(ix + 12.0, top + 33.0, inner - 90.0, 18.0, pkg, 11.0, &self.sub(), false, 0);
                            if app["manager"].as_bool().unwrap_or(false) { p.text(ix + inner - 68.0, top + 15.0, 55.0, 20.0, "管理器", 10.5, &self.good(), true, 2); }
                            if selected == pkg { p.text(ix + inner - 28.0, top + 18.0, 20.0, 20.0, "✓", 14.0, &self.accent(), true, 1); }
                            self.tap(hits, &format!("manager_pick:{pkg}"), ix, top, inner, 62.0);
                        }
                        top += 62.0;
                    }
                } else {
                    let sel = self.s("manager_package");
                    self.list_row(hits, p, "manager_pick:", "自动选择", "优先已安装的 KSU 家族管理器", ix, top, inner, sel.is_empty()); top += 62.0;
                    let managers = self.data["managers"].as_array().cloned().unwrap_or_default();
                    let mut shown = 0;
                    for app in &managers {
                        let pkg = app["pkg"].as_str().unwrap_or(""); let label = app["label"].as_str().unwrap_or(pkg);
                        if clipped(top, 62.0, y) { self.list_row(hits, p, &format!("manager_pick:{pkg}"), label, pkg, ix, top, inner, sel == pkg); } top += 62.0; shown += 1;
                    }
                    if shown == 0 && clipped(top, 52.0, y) { p.text(ix + 4.0, top + 6.0, inner - 8.0, 42.0, "未检测到已知的已安装管理器。\n可从已安装应用列表手动选择。", 12.0, &self.sub(), false, 0); } top += 52.0;
                    if clipped(top, 62.0, y) { self.list_row(hits, p, "manager_page:apps", "选择其他应用…", "新品牌、改名包或分身应用也可手动选择", ix, top, inner, false); } top += 62.0;
                }
            }
            Sheet::Support => {
                let version = self.s("version_text");
        let items = [("ExtractKit", version.as_str(), "本机工具与使用说明"), ("导出运行报告", "在系统文件选择器中选择保存位置", "diagnostic_export"), ("复制诊断摘要", "将当前版本和设备信息复制到剪贴板", "diagnostic_copy")];
                for (title, sub, id) in items { if clipped(top, 74.0, y) { self.list_row(hits, p, if id == "diagnostic_export" || id == "diagnostic_copy" { id } else { "" }, title, sub, ix, top, inner, false); } top += 74.0; }
                if clipped(top, 60.0, y) { p.text(ix + 4.0, top + 4.0, inner - 8.0, 56.0, "感谢开源社区与所有漏洞研究者。", 12.0, &self.sub(), false, 0); }
            }
        }
        // Record painted content bottom in viewport-relative space so scrolling is deterministic.
        let content_bottom = top + self.sheet_scroll + 12.0;
        self.sheet_max_scroll = (content_h - (height - 16.0)).max(0.0);
        self.sheet_scroll_target = self.sheet_scroll_target.clamp(0.0, self.sheet_max_scroll);
        self.tap(hits, "sheet:scroll", x, y + 14.0, w, height - 20.0);
    }
}
fn end_viewport(y: f32, height: f32) -> f32 { y + height - 8.0 }
fn sheet_visible(y: f32, h: f32, clip_top: f32, clip_bottom: f32) -> bool { y < clip_bottom && y + h > clip_top }
pub fn call(args: &str, now: u64) -> String {
    let Ok(req) = serde_json::from_str::<Value>(args) else { return r#"{"error":"bad_json"}"#.into(); };
    let mut scene = SCENE.get_or_init(|| Mutex::new(Scene::new())).lock().unwrap();
    let s = &mut *scene;
    s.commands.clear();
    let event = req["event"].as_str().unwrap_or("frame");
    if let Some(d) = req.get("data") { if d.is_object() { s.data = d.clone(); } }
    let accepted = s.b("legal_accepted");
    if accepted != s.legal {
        s.legal = accepted;
        s.legal_scroll = 0.0; s.legal_scroll_max = 0.0; s.legal_slider = 0.0;
        s.legal_confirm_since = None; s.legal_notified = false; s.legal_since = now;
        s.ptr = None;
    }
    if s.legal_since == 0 { s.legal_since = now; }
    let dark = s.b("dark"); let reduced = s.b("reduced");
    if dark != s.dark { s.prev_dark = s.dark; s.theme_since = now; s.dark = dark; }
    s.reduced = reduced;
    let tt = req["tab"].as_str().unwrap_or("");
    let te = match tt { "home" => Some(Tab::Home), "calibration" => Some(Tab::Calibration), "find" => Some(Tab::Find), "thanks" => Some(Tab::Thanks), _ => None };
    if let Some(t) = te { if t != s.tab { s.from_tab = s.tab; s.tab = t; s.page_since = now; s.nav_since = now; s.page_scroll = 0.0; s.scroll = 0.0; s.scroll_target = 0.0; } }
    let sheet = match req["sheet"].as_str().unwrap_or("") { "backend" => Some(Sheet::Backend), "manager" => Some(Sheet::Manager), "log" => Some(Sheet::Log), "support" => Some(Sheet::Support), "kernel" => Some(Sheet::Kernel), "loader" => Some(Sheet::Loader), _ => None };
    if sheet != s.sheet { if let Some(new_sheet) = sheet { s.sheet = Some(new_sheet); s.sheet_close = None; s.sheet_since = now; s.sheet_scroll_target = 0.0; s.sheet_scroll = 0.0; } else if let Some(old) = s.sheet.take() { s.sheet_close = Some((old, now)); } }
    s.w = req["w"].as_f64().unwrap_or(412.0).clamp(280.0, 1024.0) as f32;
    s.h = req["h"].as_f64().unwrap_or(915.0).clamp(480.0, 1600.0) as f32;
    s.now = now;
    let dl: Vec<u64> = ["full_ota", "boot_img"].iter().filter(|k| s.data[*k]["active"].as_bool().unwrap_or(false)).map(|_| now).collect();
    if dl.len() == 1 && s.active_dl.len() != 1 { s.dl_since = now; }
    if s.active_dl.len() != dl.len() && dl.len() == 1 { s.dl_since = now; }
    let _ = dl;
    let x = req["x"].as_f64().unwrap_or(0.0) as f32; let y = req["y"].as_f64().unwrap_or(0.0) as f32;
    let time = req["t"].as_u64().unwrap_or(now);
    if !s.legal {
        let (rx, ry, rw, rh) = s.legal_rail;
        match event {
            "down" => {
                if s.legal_confirm_since.is_none() {
                    let on_rail = x >= rx - 6.0 && x <= rx + rw + 6.0 && y >= ry - 6.0 && y <= ry + rh + 6.0;
                    s.ptr = Some((Some(Hit { id: if on_rail { "legal:rail".into() } else { "legal:scroll".into() }, x: rx, y: ry, w: rw, h: rh }), x, y, time, false));
                }
            }
            "move" => {
                if let Some((pressed, sy, py, since, dragging)) = s.ptr.clone() {
                    if pressed.as_ref().map(|h| h.id == "legal:rail").unwrap_or(false) {
                        let kw = 46.0; let travel = (rw - 10.0 - kw).max(1.0);
                        let frac = ((x - rx - 5.0 - kw / 2.0) / travel).clamp(0.0, 1.0);
                        s.legal_slider = frac;
                        s.ptr = Some((pressed, sy, y, since, true));
                    } else if dragging {
                        let delta = py - y;
                        s.legal_scroll = (s.legal_scroll + delta).clamp(0.0, s.legal_scroll_max);
                        s.ptr = Some((pressed, sy, y, since, true));
                    } else if (y - sy).abs() > 9.0 {
                        s.ptr = Some((pressed, sy, y, since, true));
                    } else {
                        s.ptr = Some((pressed, sy, y, since, false));
                    }
                }
            }
            "up" => {
                if let Some((pressed, _, _, _, _)) = s.ptr.take() {
                    if pressed.as_ref().map(|h| h.id == "legal:rail").unwrap_or(false) {
                        if s.legal_slider >= 0.86 {
                            s.legal_slider = 1.0;
                            s.legal_confirm_since = Some(now);
                        } else {
                            s.legal_slider = 0.0;
                        }
                    }
                }
            }
            "cancel" | "hold" => { s.ptr = None; }
            _ => {}
        }
    } else {
    match event {
        "down" => {
            // Bind the pressed target to the last painted snapshot, not the next frame.
            let found = if s.sheet.is_some() || s.sheet_close.is_some() {
                if s.hits.first().map(|h| h.id == "backdrop").unwrap_or(false) || s.hit("#sheet_bg", y) { None } else { s.hits.iter().rev().find(|h| h.x <= x && x <= h.x + h.w && h.y <= y && y <= h.y + h.h).cloned() }
            } else { s.hits.iter().rev().find(|h| !h.id.is_empty() && h.x <= x && x <= h.x + h.w && h.y <= y && y <= h.y + h.h).cloned() };
            s.ptr = Some((found, x, y, time, false));
            s.hold_since = now;
        }
        "move" => {
            if let Some((_, sy, py, since, dragging)) = s.ptr {
                let delta = py - y;
                if dragging {
                    const K: f32 = 0.86;
                    if s.hit("sheet:scroll", sx_fixed(x)) && s.hit("sheet:scroll", sy) {
                        s.sheet_scroll_target = (s.sheet_scroll_target + delta * K).clamp(0.0, s.sheet_max_scroll);
                        s.sheet_scroll = (s.sheet_scroll + delta).clamp(-28.0, s.sheet_max_scroll + 28.0);
                    } else if s.sheet.is_none() {
                        s.scroll_target = (s.scroll_target + delta * K).clamp(0.0, s.max_scroll);
                        s.scroll = (s.scroll + delta).clamp(-28.0, s.max_scroll + 28.0);
                    }
                    s.ptr = Some((s.ptr.as_ref().and_then(|q| q.0.clone()), sy, y, since, true));
                } else if (y - sy).abs() > 9.0 {
                    s.ptr = Some((None, sy, y, since, true));
                    s.hold_since = now;
                }
            }
        }
        "up" => {
            if let Some((pressed, _, _, since, dragging)) = s.ptr.take() {
                    if dragging { s.ptr = None; }
                else if let Some(hit) = pressed { if time.saturating_sub(since) < 550 { s.act(&hit.id); } }
            }
        }
        "cancel" | "hold" => { s.ptr = None; }
        _ => {}
    }
    }
    // clamped scroll bounce
    let st = 1.0 - (1.0 - 0.36f32.powf(0.36)).powf(1.0);
    if s.scroll < 0.0 { s.scroll += -s.scroll * 0.22; s.scroll_target = 0.0; }
    if s.sheet_scroll < 0.0 { s.sheet_scroll += -s.sheet_scroll * 0.22; s.sheet_scroll_target = 0.0; }
    s.scroll += (s.scroll_target - s.scroll) * st;
    s.sheet_scroll += (s.sheet_scroll_target - s.sheet_scroll) * st;
    if let Some((_, t)) = s.sheet_close { if now.saturating_sub(t) > 220 { s.sheet_close = None; } }
    let mut p = Paint { w: s.w, h: s.h, nodes: Vec::new(), hits: Vec::new(), layer: 0, alpha: 1.0, clip_top: 0.0, clip_bottom: s.h };
    let active_dl: Vec<&str> = ["full_ota", "boot_img"].iter().copied().filter(|k| s.data[*k]["active"].as_bool().unwrap_or(false)).collect();
    if s.active_dl.len() != active_dl.len() { s.dl_since = now; }
    s.active_dl = active_dl.iter().map(|_| now).collect();
    let _ = tt;
    if !s.legal {
        if let Some(t) = s.legal_confirm_since {
            if now.saturating_sub(t) >= 260 && !s.legal_notified {
                s.legal_notified = true;
                s.commands.push(json!({"type":"accept_disclaimer"}));
            }
        }
    }
    s.frame(&mut p);
    serde_json::to_string(&json!({"w":s.w,"h":s.h,"tab":format!("{:?}",s.tab),"scroll":s.scroll.round(),"maxScroll":s.max_scroll.round(),"sheetScroll":s.sheet_scroll.round(),"sheetMaxScroll":s.sheet_max_scroll.round(),"nodes":p.nodes,"commands":s.commands,"hitCount":s.hits.len()})).unwrap_or_else(|_| r#"{"error":"encode"}"#.into())
}
fn sx_fixed(x: f32) -> f32 { x }
impl Scene {
    /** 首次启动的阅读确认页。文本随视口滚动，滑轨拉到底后由上层自动确认。 */
    fn draw_disclaimer(&mut self, hits: &mut Vec<Hit>, p: &mut Paint) {
        let w = self.w; let h = self.h;
        p.layer = 0; p.alpha = 1.0; p.clip_top = 0.0; p.clip_bottom = h;
        p.rect(0.0, 0.0, w, h, 0.0, &self.hex("#0B1220", "#F4F7FB"), "", 0.0, 1.0);
        p.text(24.0, 42.0, w - 48.0, 38.0, "使用前请阅读并确认", 24.0, &self.ink(), true, 0);
        p.text(24.0, 84.0, w - 48.0, 22.0, "ExtractKit · 授权范围与风险提示", 12.0, &self.sub(), false, 0);

        let vx = 24.0; let vy = 120.0; let vw = w - 48.0; let vh = (h - 306.0).max(120.0);
        p.rect(vx, vy, vw, vh, 18.0, &self.card(), &self.card_stroke(), 0.8, 1.0);
        let lines: &[&str] = &[
            "1. 请仅在您拥有或已获得明确授权的设备上使用 ExtractKit。",
            "2. 本应用通过系统公开或半公开的漏洞原语获取临时内核权限，用于您主动发起的安全研究与设备维护。",
            "3. 提权过程会修改内核对象与安全策略。不同固件、热补丁与后台应用都可能影响结果。",
            "4. 失败可能造成内核崩溃、设备重启、卡死、数据损坏或无法开机。请事先完整备份重要数据并确认有恢复方案。",
            "5. 运行期间请不要锁屏、切换用户、断开授权服务或手动结束进程；载荷驻留是维持状态的一部分。",
            "6. 提权成功后仅由统一收尾入口按您选择的装载器注册管理器，并尝试恢复 SELinux 强制模式。",
            "7. 内核档案只对表内精确匹配的版本生效。拿不准时请先到标定页核对，不要混用其他固件的档案或符号表。",
            "8. 本应用不承诺特定设备一定成功，也不对设备损坏、保修失效或数据丢失承担责任。",
            "9. 运行日志与诊断信息只在本机生成；只有您主动导出或分享时才会离开设备。",
            "10. 您应自行确认当地法律法规、设备保修条款与所在组织的安全政策是否允许此类操作。",
            "",
            "继续操作即表示您已理解上述说明，并自愿承担相关风险。",
        ];
        let line_h = 24.0; let content_h = lines.len() as f32 * line_h + 28.0;
        self.legal_scroll_max = (content_h - vh).max(0.0);
        self.legal_scroll = self.legal_scroll.clamp(0.0, self.legal_scroll_max);
        self.tap(hits, "legal:scroll", vx, vy, vw, vh);
        p.clip_top = vy + 1.0; p.clip_bottom = vy + vh - 1.0;
        for (i, line) in lines.iter().enumerate() {
            let y = vy + 16.0 + i as f32 * line_h - self.legal_scroll;
            if y + line_h >= vy && y <= vy + vh {
                p.text(vx + 16.0, y, vw - 32.0, line_h, line, 13.0, &self.ink(), false, 0);
            }
        }
        p.clip_top = 0.0; p.clip_bottom = h;

        let rx = 30.0; let rw = w - 60.0; let rh = 48.0; let ry = h - 128.0;
        self.legal_rail = (rx, ry, rw, rh);
        self.tap(hits, "legal:rail", rx, ry, rw, rh);
        let hint = if self.legal_confirm_since.is_some() { "已确认，即将进入 ExtractKit" } else { "阅读后请将滑块拖到最右端确认" };
        p.text(30.0, ry - 32.0, w - 60.0, 22.0, hint, 12.0, &self.sub(), false, 0);
        p.rect(rx, ry, rw, rh, 24.0, &self.hex("#18263D", "#E3ECF8"), &self.card_stroke(), 0.8, 1.0);
        let kw = 44.0; let travel = (rw - 8.0 - kw).max(1.0);
        let fill_w = kw + travel * self.legal_slider.clamp(0.0, 1.0);
        p.rect(rx + 2.0, ry + 2.0, fill_w, rh - 4.0, 22.0, &self.accent_soft(), "", 0.0, 1.0);
        let kx = rx + 4.0 + travel * self.legal_slider.clamp(0.0, 1.0);
        p.rect(kx, ry + 4.0, kw, rh - 8.0, 20.0, &self.accent(), "", 0.0, 1.0);
        p.text(kx, ry + 14.0, kw, 22.0, if self.legal_slider >= 0.86 { "✓" } else { "›" }, 18.0, &self.hex("#07111F", "#FFFFFF"), true, 1);
    }
    fn hit(&self, id: &str, _y: f32) -> bool { self.hits.iter().any(|h| h.id == id) }
    fn frame(&mut self, p: &mut Paint) {
        self.hits.clear();
        let w = self.w; let h = self.h;
        if !self.legal {
            let mut legal_hits = Vec::new();
            self.draw_disclaimer(&mut legal_hits, p);
            self.hits = legal_hits;
            return;
        }
        let ratio = (self.h / 915.0).clamp(0.72, 1.12);
        let top = (16.0 + self.nav_since as f32 * 0.0 + 58.0 * ratio).clamp(66.0, 106.0);
        let bottom = (h - 94.0).max(74.0 * ratio + 80.0);
        let mut hits = Vec::new();
        let mut bars = Vec::new();
        let page_y = -self.scroll;
        p.clip_top = top; p.clip_bottom = bottom;
        self.draw_current(&mut hits, p, page_y, top, bottom);
        p.clip_top = 0.0; p.clip_bottom = h;
        self.tab_bar(&mut bars, p, w, h, bottom);
        if self.sheet.is_none() { hits.extend(bars); }
        // 主题圆钮：顶部右侧，始终在内容之上。
        let tx = w - 58.0; let ty = top + 14.0;
        p.circle(tx, ty, 18.0, &self.hex("#22FFFFFF", "#1A0F1A2E"), &self.card_stroke(), 0.8, 1.0);
        p.text(tx - 18.0, ty - 13.0, 36.0, 26.0, if self.dark { "☀" } else { "☾" }, 16.0, &self.ink(), true, 1);
        if self.sheet.is_none() { hits.push(Hit { id: "theme".into(), x: tx - 24.0, y: ty - 24.0, w: 48.0, h: 48.0 }); }
        if let Some(sh) = self.sheet { self.draw_sheet(&mut hits, p, sh, bottom); }
        else if let Some((sh, _)) = self.sheet_close { self.draw_sheet(&mut hits, p, sh, bottom); }
        self.hits = hits;
        self.hits.retain(|hit| hit.y >= 0.0 && hit.y + hit.h <= h && hit.x >= 0.0 && hit.x + hit.w <= w);
        for n in &mut p.nodes { if let Some(o) = n.as_object_mut() { o.entry("layer").or_insert(json!(0)); o.entry("a").or_insert(json!(1.0)); } }
    }
    fn draw_current(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, y: f32, top: f32, bottom: f32) {
        let inner = self.h - top - (self.h - bottom);
        let _ = inner;
        // Each page's content is drawn into its own layout cache; pointer positions are final screen space.
        // 所有页面节点都以屏幕坐标（y = top - scroll）落点，命中区域与节点同坐标。
        let page_top = top + y;
        match self.tab {
            Tab::Home => self.home_page(hits, p, page_top),
            Tab::Calibration => self.calib_page(hits, p, page_top),
            Tab::Find => self.find_page(hits, p, page_top),
            Tab::Thanks => self.thanks_page(p, page_top),
        }
        self.max_scroll = (self.content_bottom - (bottom - 12.0)).max(0.0);
        self.scroll_target = self.scroll_target.clamp(0.0, self.max_scroll);
        if self.scroll > self.max_scroll { self.scroll = self.max_scroll; }
        hits.retain(|hit| hit.y + hit.h >= top && hit.y <= bottom);
    }
    fn tab_bar(&mut self, hits: &mut Vec<Hit>, p: &mut Paint, w: f32, h: f32, bottom: f32) {
        let bw = w.min(540.0) - 28.0; let bx = (w - bw) / 2.0; let by = bottom - 86.0;
        p.rect(bx, by, bw, 68.0, 34.0, &self.hex("#EE152238", "#F0FFFFFF"), &self.card_stroke(), 1.0, 1.0);
        let gap = 8.0; let cw = (bw - 16.0 - 4.0 * gap) / 4.0;
        let tabs = [(Tab::Home, "首页", "⌂"), (Tab::Calibration, "标定", "◎"), (Tab::Find, "找包", "⛭"), (Tab::Thanks, "致谢", "♡")];
        let _ = h;
        for (i, (tab, title, icon)) in tabs.iter().enumerate() {
            let x = bx + 8.0 + i as f32 * (cw + gap); let selected = self.tab == *tab;
            hits.push(Hit { id: format!("tab:{}", match tab { Tab::Home => "home", Tab::Calibration => "calibration", Tab::Find => "find", Tab::Thanks => "thanks" }), x, y: by + 6.0, w: cw, h: 56.0 });
            if selected { p.rect(x, by + 9.0, cw, 50.0, 25.0, &self.accent_soft(), "" , 0.0, 1.0); }
            let color = if selected { self.accent() } else { self.sub() };
            p.text(x, by + 11.0, cw, 25.0, icon, 19.0, &color, selected, 1);
            p.text(x, by + 36.0, cw, 18.0, title, 11.0, &color, selected, 1);
        }

        let _ = (w, by, cw);
    }
}
fn ease_out(x: f32) -> f32 { let c = (x.clamp(0.0, 1.0) - 1.0); 1.0 + c * c * c }
fn prog(now: u64, since: u64, duration: u64, reduced: bool) -> f32 { if reduced { 1.0 } else { (now.saturating_sub(since) as f32 / duration.max(1) as f32).clamp(0.0, 1.0) } }

fn sheet_id(s: Sheet) -> &'static str { match s { Sheet::Backend => "backend", Sheet::Manager => "manager", Sheet::Log => "log", Sheet::Support => "support", Sheet::Kernel => "kernel", Sheet::Loader => "loader" } }
