package com.extractkit.rustuidebug

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import kotlinx.coroutines.launch
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

private data class RustUiState(val tab: String = "home", val dark: Boolean = false, val safe: Boolean = true, val sheet: String? = null, val download: String = "idle", val progress: Float = 0f, val toast: String = "")
private data class RustTransition(val durationMs: Int = 280, val delayMs: Int = 0, val easing: Int = 0)
private val RustPageEnter = RustTransition(280, 0, 0)
private val RustPageExit = RustTransition(180, 0, 0)
private val RustTabIndicator = RustTransition(360, 0, 1)
private val RustButtonEnter = RustTransition(500, 480, 1)
private val RustButtonExit = RustTransition(500, 0, 1)
private val RustDownloadHoldMs = 900

class RustUiDebugActivity : ComponentActivity() { override fun onCreate(savedInstanceState: Bundle?) { super.onCreate(savedInstanceState); setContent { RustUiDebugScreen() } } }

@Composable
private fun RustUiDebugScreen() {
    var state by remember { mutableStateOf(RustUiState()) }
    val scope = rememberCoroutineScope()
    val pressed = remember { Animatable(1f) }
    val indicator = remember { Animatable(0f) }
    val download = remember { Animatable(0f) }
    val toastAlpha = remember { Animatable(0f) }
    val scrim = remember { Animatable(0f) }
    val sheetY = remember { Animatable(1f) }
    val background = if (state.dark) Color(0xFF111522) else Color(0xFFE9F3FF)
    val ink = if (state.dark) Color.White else Color(0xFF17202B)
    val sub = if (state.dark) Color(0xFFC4D2E2) else Color(0xFF5C6B7A)
    val card = if (state.dark) Color(0x35FFFFFF) else Color(0x72FFFFFF)
    val tabs = listOf("home" to "主页", "calib" to "标定", "find" to "找包", "thanks" to "致谢")
    val density = LocalDensity.current

    LaunchedEffect(state.tab) {
        indicator.animateTo(tabs.indexOfFirst { it.first == state.tab }.coerceAtLeast(0).toFloat(), tween(RustTabIndicator.durationMs, easing = CubicBezierEasing(0.34f, 1.4f, 0.5f, 1f)))
    }
    LaunchedEffect(state.sheet != null) {
        scrim.animateTo(if (state.sheet != null) 1f else 0f, tween(if (state.sheet != null) 170 else 200))
        sheetY.animateTo(if (state.sheet != null) 0f else 1f, tween(if (state.sheet != null) 320 else 240, easing = if (state.sheet != null) CubicBezierEasing(0.2f, 0.85f, 0.25f, 1.12f) else CubicBezierEasing(0.4f, 0f, 1f, 1f)))
    }
    LaunchedEffect(state.download) {
        if (state.download == "running") {
            while (state.download == "running" && state.progress < 100f) { delay(70); state = state.copy(progress = (state.progress + 1.7f).coerceAtMost(100f)) }
            if (state.download == "running") {
                state = state.copy(download = "complete", progress = 100f, toast = "下载完成")
                toastAlpha.snapTo(1f)
                delay(RustDownloadHoldMs.toLong())
                state = state.copy(download = "dismissed")
                download.animateTo(0f, tween(RustButtonExit.durationMs, easing = CubicBezierEasing(0.34f, 1.4f, 0.64f, 1f)))
                toastAlpha.animateTo(0f, tween(220))
            }
        }
    }
    Box(Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(background, if (state.dark) Color(0xFF1D2940) else Color(0xFFD8ECFF)))) ) {
        Box(Modifier.fillMaxSize().background(Brush.radialGradient(listOf(Color.Transparent, if (state.dark) Color(0x22334DFF) else Color(0x2274CFFF)))))
        Column(Modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 14.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(if (state.tab == "home") "ExtractKit" else tabs.first { it.first == state.tab }.second, fontSize = 29.sp, fontWeight = FontWeight.Bold, color = ink, modifier = Modifier.weight(1f))
                Box(Modifier.size(44.dp).clip(CircleShape).background(card).clickable { state = state.copy(dark = !state.dark) }, contentAlignment = Alignment.Center) { Text(if (state.dark) "☾" else "☀", fontSize = 21.sp, color = ink) }
            }
            Spacer(Modifier.height(18.dp))
            AnimatedContent(targetState = state.tab, transitionSpec = { (fadeIn(tween(RustPageEnter.durationMs)) + slideInVertically(initialOffsetY = { -18 })).togetherWith(fadeOut(tween(RustPageExit.durationMs)) + slideOutVertically(targetOffsetY = { 18 })) }, label = "rust-page") { tab ->
                when (tab) {
                    "home" -> RustHomeCard(ink, sub, card, { state = state.copy(sheet = "backend") }, { state = state.copy(sheet = "manager") }, { state = state.copy(sheet = "log") })
                    "calib" -> RustCalibCard(ink, sub, card, { state = state.copy(toast = "已选择 boot.img") }, { state = state.copy(toast = "已选择 profile") })
                    "find" -> RustFindCard(state, ink, sub, card, {
                        if (state.download == "idle" || state.download == "dismissed") {
                            state = state.copy(download = "running", progress = 0f)
                            scope.launch { download.snapTo(0f); download.animateTo(1f, tween(RustButtonEnter.durationMs + RustButtonEnter.delayMs, easing = CubicBezierEasing(0.34f, 1.4f, 0.64f, 1f))) }
                        }
                    })
                    "thanks" -> RustThanksCard(ink, sub, card)
                }
            }
        }
        Box(Modifier.fillMaxSize().background(Color(0x56000000).copy(alpha = scrim.value * 0.58f)).clickable(enabled = state.sheet != null) { state = state.copy(sheet = null) })
        if (state.sheet != null) Box(Modifier.fillMaxWidth().align(Alignment.BottomCenter).offset(y = (sheetY.value * 220).dp).background(if (state.dark) Color(0xE6263247) else Color(0xF2FFFFFF), RoundedCornerShape(26.dp)).padding(22.dp)) {
            Column { Text("面板 · ${state.sheet}", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = ink); Spacer(Modifier.height(12.dp)); Text("所有面板进入、退出与点击都使用统一过渡时间线。", color = sub, fontSize = 14.sp); Spacer(Modifier.height(18.dp)); Button(onClick = { state = state.copy(sheet = null) }) { Text("关闭") } }
        }
        Box(Modifier.fillMaxWidth().align(Alignment.BottomCenter).padding(28.dp)) {
            Box(Modifier.fillMaxWidth().height(64.dp).clip(RoundedCornerShape(32.dp)).background(if (state.dark) Color(0x3BFFFFFF) else Color(0xB3FFFFFF)).border(1.dp, Color(0x2AFFFFFF), RoundedCornerShape(32.dp))) {
                val indX = (indicator.value * 86).dp
                Box(Modifier.fillMaxHeight().width(86.dp).offset(x = indX).clip(RoundedCornerShape(28.dp)).background(if (state.dark) Color(0x28FFFFFF) else Color(0x25000000)))
                Row(Modifier.fillMaxSize()) { tabs.forEach { (id, label) -> Box(Modifier.weight(1f).fillMaxHeight().clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { state = state.copy(tab = id) }, contentAlignment = Alignment.Center) { Text(label, fontWeight = FontWeight.SemiBold, color = if (state.tab == id) ink else sub) } } }
            }
        }
        if (state.toast.isNotEmpty()) Box(Modifier.align(Alignment.TopCenter).padding(top = 36.dp).alpha(toastAlpha.value).clip(RoundedCornerShape(22.dp)).background(if (state.dark) Color(0xE6263247) else Color(0xEFFFFFFF)).padding(horizontal = 20.dp, vertical = 12.dp)) { Text(state.toast, color = ink) }
        LaunchedEffect(state.toast) { if (state.toast.isNotEmpty() && state.download != "complete") { toastAlpha.snapTo(1f); delay(1200); toastAlpha.animateTo(0f); state = state.copy(toast = "") } }
    }
}

@Composable
private fun RustGlassCard(card: Color, content: @Composable ColumnScope.() -> Unit) { Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(card).border(1.dp, Color(0x32FFFFFF), RoundedCornerShape(18.dp)).padding(16.dp), content = content) }

@Composable
private fun RustHomeCard(ink: Color, sub: Color, card: Color, onBackend: () -> Unit, onManager: () -> Unit, onLog: () -> Unit) { RustGlassCard(card) { Text("就绪", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = ink); Text("点下方按钮开始", color = Color(0xFF22B573)); Spacer(Modifier.height(16.dp)); Text("设备", fontWeight = FontWeight.Bold, color = ink); Text("HONOR PPG-AN00", color = sub); Spacer(Modifier.height(10.dp)); Text("内核", fontWeight = FontWeight.Bold, color = ink); Text("6.6.118-android15-8-g554929766a0d", color = sub); Spacer(Modifier.height(10.dp)); Text("执行链路", fontWeight = FontWeight.Bold, color = ink); Text("CVE-2026-99235 · tracefs hist UAF", color = sub, modifier = Modifier.clickable(onClick = onBackend)); Spacer(Modifier.height(10.dp)); Text("根管理器", fontWeight = FontWeight.Bold, color = ink); Text("KowSU", color = sub, modifier = Modifier.clickable(onClick = onManager)); Spacer(Modifier.height(16.dp)); Button(onClick = onLog) { Text("开始提权") } } }
@Composable
private fun RustCalibCard(ink: Color, sub: Color, card: Color, onBoot: () -> Unit, onProfile: () -> Unit) { RustGlassCard(card) { Text("标定", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = ink); Text("导入本机固件包与 profile，解析内核符号偏移并生成可分享的标定档。", color = sub); Spacer(Modifier.height(16.dp)); Button(onClick = onBoot, modifier = Modifier.fillMaxWidth()) { Text("导入 boot.img") }; Spacer(Modifier.height(10.dp)); Button(onClick = onProfile, modifier = Modifier.fillMaxWidth()) { Text("导入 profile") }; Spacer(Modifier.height(12.dp)); Text("解析日志", fontWeight = FontWeight.Bold, color = ink); Text("尚未解析。导入 boot.img 后显示内核 / 符号 / 偏移。", color = sub) } }
@Composable
private fun RustFindCard(state: RustUiState, ink: Color, sub: Color, card: Color, onDownload: () -> Unit) {
    val active = state.download != "dismissed"
    Column { RustGlassCard(card) { Text("本机 · 设备与内核", color = sub, fontSize = 12.sp); Text("HONOR PPG-AN00", fontWeight = FontWeight.Bold, color = ink); Text("11.0.0.109 (SP8C00E109R104P1) · HONOR", color = sub); Spacer(Modifier.height(10.dp)); Text("内核", fontWeight = FontWeight.Bold, color = ink); Text("6.6.118-android15-8-g554929766a0d-abogki544555896-4k", color = sub) }; Spacer(Modifier.height(14.dp)); if (active) RustGlassCard(card) { Text("匹配结果 · boot.img · 96 MB", color = sub, fontSize = 12.sp); Text("PPG-AN00 · 11.0.0.109", fontWeight = FontWeight.Bold, color = ink); Text("version_id 978762 · patch 2026-12-01 · 7.77 GB · 命中", color = sub); Spacer(Modifier.height(12.dp)); if (state.download != "idle") { Box(Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)).background(if (state.dark) Color(0x33FFFFFF) else Color(0x22000000))) { Box(Modifier.fillMaxWidth(fraction = state.progress / 100f).fillMaxHeight().clip(RoundedCornerShape(4.dp)).background(Color(0xFF22B573))) }; Spacer(Modifier.height(8.dp)); Text("${state.progress}%", color = sub); Text(if (state.download == "complete") "完成" else if (state.download == "running") "下载中…" else "下载 boot.img", color = if (state.download == "complete") Color(0xFF22B573) else ink) } }; Spacer(Modifier.height(18.dp)); if (active) Button(onClick = onDownload, modifier = Modifier.align(Alignment.CenterHorizontally)) { Text(if (state.download == "complete") "✓ 已完成" else "下载 boot.img") } }
}
@Composable
private fun RustThanksCard(ink: Color, sub: Color, card: Color) { RustGlassCard(card) { Text("致谢", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = ink); Spacer(Modifier.height(12.dp)); Text("上游 · 漏洞提取仓", color = sub); Text("woshigenm/CVE-2026-98260", color = ink); Text("Aoki-Shinshi/CVE-2026-99235", color = ink); Spacer(Modifier.height(12.dp)); Text("特别鸣谢 · AI", color = sub); Text("DeepSeek", color = ink) } }