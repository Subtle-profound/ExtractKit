package com.extractkit.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateDp
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.foundation.Canvas
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

// ══════════════════════════════════════════════════════════════════════════
// 四个底部 tab 页，结构照网页定稿 ui-loop/demo/ek-mainui.html：
//   标定页 = 副标题 + 两个全宽按钮 + 融入卡片的解析日志 + 宽胶囊/圆钮
//   找包页 = 本机卡 + 居中匹配胶囊 + 命中后「匹配结果·boot.img」合并卡 + 卡外独立下载胶囊
//   致谢页 = 上游仓(GitHub图标) + testers + AI 三张卡
// ══════════════════════════════════════════════════════════════════════════

internal enum class MainTab(val label: String, val icon: Int) {
    HOME("主页", R.drawable.ic_tab_home),
    CALIB("标定", R.drawable.ic_tab_calib),
    FIND("找包", R.drawable.ic_tab_find),
    THANKS("致谢", R.drawable.ic_tab_thanks);
}

private val TabInk: Color @Composable get() = paletteFor(EkTheme.mixCoarse).ink
private val TabSub: Color @Composable get() = paletteFor(EkTheme.mixCoarse).sub
private val TabFaint: Color @Composable get() = paletteFor(EkTheme.mixCoarse).faint
private val TabOk: Color @Composable get() = paletteFor(EkTheme.mixCoarse).ok
private val TabPal: EkPalette @Composable get() = paletteFor(EkTheme.mixCoarse)

// 玻璃卡片容器（网页 .glass.card）：圆角 + padding h16/v12
@Composable
private fun RoundedBox(
    backdrop: com.kyant.backdrop.Backdrop,
    modifier: Modifier = Modifier,
    radius: androidx.compose.ui.unit.Dp = 15.dp,
    static: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    val px = with(LocalDensity.current) { radius.toPx() }
    val shape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    Column(
        modifier.fillMaxWidth().glassFlat(backdrop, shape, static = static).padding(horizontal = 15.dp, vertical = 12.dp),
        content = content,
    )
}

// 页标题 + 可选副标题（网页 .sec-h / .sec-sub）
@Composable
private fun SectionHead(title: String, sub: String, scroll: androidx.compose.foundation.ScrollState? = null, backdrop: top.yukonga.miuix.kmp.blur.LayerBackdrop? = null) {
    val bodyBase: @Composable () -> Unit = {
        Text(title, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = TabInk)
        if (sub.isNotEmpty()) {
            Spacer(Modifier.height(5.dp))
            Text(sub, fontSize = 13.5.sp, color = TabSub, lineHeight = 22.sp)
        }
    }
    if (backdrop != null) {
        FixedHeader(backdrop, TabPal.card, 64.dp) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 18.dp)) { bodyBase() }
        }
    } else {
        Column(Modifier.fillMaxWidth(), content = { bodyBase() })
    }
}

// 卡片小标题（网页 .cap：11px + letter-spacing）
@Composable
private fun CardCap(text: String) {
    Text(text, fontSize = 11.sp, color = TabFaint, letterSpacing = 1.sp)
}

// 卡片内一行：粗标题 + 下方小字 + 可选行尾标签（网页 .row .rt b/small + .tag.ok）
@Composable
private fun InfoRow(title: String, sub: String, tag: String? = null) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = TabInk,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(2.dp))
            Text(sub, fontSize = 13.5.sp, color = TabSub, lineHeight = 19.sp)
        }
        if (tag != null) {
            Spacer(Modifier.width(8.dp))
            Text(tag, fontSize = 11.5.sp, color = TabOk)
        }
    }
}

// 全宽按钮（网页 .btn：icon + text，圆角15，min-height50）
@Composable
private fun FullBtn(
    icon: Int,
    label: String,
    onClick: () -> Unit,
    backdrop: com.kyant.backdrop.Backdrop,
) {
    val px = with(LocalDensity.current) { 15.dp.toPx() }
    val shape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    Row(
        Modifier.fillMaxWidth().height(50.dp).glass(backdrop, shape)
            .glassClickable(onClick = onClick).padding(horizontal = 15.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Image(painterResource(icon), null, Modifier.size(18.dp),
            contentScale = ContentScale.Fit, colorFilter = ColorFilter.tint(TabSub))
        Spacer(Modifier.width(10.dp))
        Text(label, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = TabInk)
    }
}

// 居中胶囊操作按钮（网页 .btn.cap-btn：min-width168 / 全圆角 / 居中）
/** 形变胶囊只在没落位时建变换图层；落位后撤掉，避免图层边界裁掉内部玻璃投影。 */
@Composable
private fun Modifier.revealLayer(progress: State<Float>): Modifier {
    val animating by remember { derivedStateOf { progress.value < 1f } }
    return if (animating) {
        Modifier.shadowSafeLayer(margin = 48.dp) {
            val v = progress.value
            alpha = v
            val s = 0.86f + 0.14f * v
            scaleX = s
            scaleY = s
            translationY = (1f - v) * 18.dp.toPx()
        }
    } else this
}

@Composable
private fun CenterCapBtn(
    icon: Int,
    label: String,
    onClick: () -> Unit,
    backdrop: com.kyant.backdrop.Backdrop,
    modifier: Modifier = Modifier,
) {
    val px = with(LocalDensity.current) { 25.dp.toPx() }
    val shape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    Row(
        modifier.widthIn(min = 168.dp).height(50.dp).glass(backdrop, shape)
            .glassClickable(onClick = onClick).padding(horizontal = 24.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Image(painterResource(icon), null, Modifier.size(18.dp),
            contentScale = ContentScale.Fit, colorFilter = ColorFilter.tint(TabSub))
        Spacer(Modifier.width(8.dp))
        Text(label, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = TabInk,
            maxLines = 1)
    }
}

// 底部宽胶囊（网页 .pill.main：min-height56 / 圆28 / 可收缩至300）
@Composable
private fun WidePill(
    label: String,
    onClick: () -> Unit,
    backdrop: com.kyant.backdrop.Backdrop,
    modifier: Modifier = Modifier,
) {
    val px = with(LocalDensity.current) { 28.dp.toPx() }
    val shape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    Box(
        modifier.height(56.dp).glass(backdrop, shape).glassClickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) { Text(label, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = TabInk, maxLines = 1) }
}

// 底部圆形小钮（网页 .pill.log：56×56 正圆）
@Composable
private fun RoundPill(
    label: String,
    onClick: () -> Unit,
    backdrop: com.kyant.backdrop.Backdrop,
) {
    val px = with(LocalDensity.current) { 28.dp.toPx() }
    val shape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    Box(
        Modifier.size(56.dp).glass(backdrop, shape).glassClickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) { Text(label, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = TabInk, maxLines = 1) }
}

// ═══════════════════════════════════ 标定页 ═══════════════════════════════════
@Composable
internal fun TabCalibration(
    backdrop: com.kyant.backdrop.Backdrop,
    headerBackdrop: top.yukonga.miuix.kmp.blur.LayerBackdrop,
    pickBoot: () -> Unit,
    pickProfile: () -> Unit,
    save: () -> Unit,
    share: () -> Unit,
    model: CalibrationModel,
) {
    val tabScroll = rememberScrollState()
     Column(Modifier.fillMaxSize().verticalScroll(tabScroll).padding(bottom = 120.dp)) {
         Spacer(Modifier.height(with(LocalDensity.current) { WindowInsets.systemBars.getTop(LocalDensity.current).toDp() } + 64.dp + 24.dp))
         SectionHead("标定", "", tabScroll, backdrop = headerBackdrop)
         // 六条链的可用性：标定页直接回答「这台哪条链有参数」。
        // 未解析时也显示六行（含 M6 的 98260 / 99490），名单与标定结果共用 CHAIN_NAMES，避免漂移。
        RoundedBox(backdrop) {
            CardCap("链路可用性")
            Box(Modifier.fillMaxWidth().height(1.dp).background(TabPal.divider))
            Spacer(Modifier.height(10.dp))
            if (model.chainRows.isEmpty()) {
                CHAIN_NAMES.forEach { name ->
                    Row(
                        Modifier.fillMaxWidth().padding(vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("○", fontSize = 10.sp, color = TabFaint)
                        Spacer(Modifier.width(8.dp))
                        Text(name, fontSize = 12.5.sp, color = TabSub, modifier = Modifier.width(150.dp))
                        Text("未标定", fontSize = 12.5.sp, color = TabFaint)
                    }
                }
            } else {
                model.chainRows.forEach { row ->
                    val ok = row.second.startsWith("✓")
                    Row(
                        Modifier.fillMaxWidth().padding(vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(if (ok) "●" else "○", fontSize = 10.sp, color = if (ok) TabOk else TabFaint)
                        Spacer(Modifier.width(8.dp))
                        Text(row.first, fontSize = 12.5.sp, color = TabSub, modifier = Modifier.width(150.dp))
                        Text(row.second, fontSize = 12.5.sp, color = if (ok) TabOk else TabSub)
                    }
                }
            }
            // N/6 汇总结论（9.702：文案里点明 98260 动态可用 / 99490 家族范围），有结论才显示。
            if (model.verdict != null) {
                Spacer(Modifier.height(6.dp))
                Text(model.verdict!!, fontSize = 12.sp, color = if (model.verdictOk) TabOk else TabSub, lineHeight = 16.sp)
            }
        }
        Spacer(Modifier.height(12.dp))
        FullBtn(R.drawable.ic_download, "导入 boot.img", pickBoot, backdrop)
        Spacer(Modifier.height(10.dp))
        FullBtn(R.drawable.ic_download, "导入 profile", pickProfile, backdrop)
        Spacer(Modifier.height(12.dp))
        RoundedBox(backdrop) {
            CardCap("解析日志")
            Box(Modifier.fillMaxWidth().height(1.dp).background(TabPal.divider))
            Spacer(Modifier.height(10.dp))
            // 显示全部日志（ring buffer 600 行）；此前 takeLast(20) 会被末尾 device_config.h 的 #define 占满，看不到内核/符号/动态锚点行
            val shown = model.logLines
            val logScroll = rememberScrollState()
            // 解析成功后自动置顶：device_config.h 几百行 #define 会把 kernel:/symbols=/动态锚点埋到顶部，不置顶用户一进来只看到末尾 #define。
            LaunchedEffect(model.canSave) { if (model.canSave) logScroll.animateScrollTo(0) }
            Text(
                if (shown.isEmpty()) "尚未解析。导入 boot.img 后显示内核 / 符号 / 偏移。" else shown.joinToString("\n"),
                // 外层 Column 已是 verticalScroll（子项拿到无限高约束），这里必须给确定高度，
                // 否则内层 verticalScroll 会抛「measured with infinity maximum height constraints」。
                // 定高 240dp：日志区高度恒定，内容再长也在框内滚，卡片不随行数忽高忽低。
                modifier = Modifier.fillMaxWidth().height(240.dp)
                    .verticalScroll(logScroll),
                fontSize = 12.sp, lineHeight = 21.sp, fontFamily = FontFamily.Monospace, color = TabSub,
            )
        }
        Spacer(Modifier.height(12.dp))
        // 保存 / 分享：导入 boot.img 并解析成功后才出现，出场与找包页下载胶囊同一套
        // （槽位高度同步长出来 + 0.86→1 pop + 上移 18dp），不凭空蹦出来。
        val showActions = model.canSave
        val reducedMotion = LocalGlassReducedMotion.current
        val slotH by animateDpAsState(
            targetValue = if (showActions) 56.dp else 0.dp,
            animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
                else if (showActions) tween(GlassMotion.ENTER_MS, easing = GlassMotion.EASE_OUT)
                else tween(GlassMotion.EXIT_MS, easing = GlassMotion.EASE_OUT),
            label = "calibActionsSlot",
        )
        val cap = animateFloatAsState(
            targetValue = if (showActions) 1f else 0f,
            animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
                else if (showActions) GlassMotion.enter() else GlassMotion.exit(),
            label = "calibActionsCap",
        )
        Box(
            Modifier.fillMaxWidth().height(slotH),
            contentAlignment = Alignment.Center,
        ) {
            if (showActions || cap.value > 0.02f) {
                Row(
                    Modifier.revealLayer(cap),
                    horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    WidePill("保存 profile", save, backdrop, Modifier.widthIn(min = 168.dp, max = 300.dp))
                    RoundPill("分享", share, backdrop)
                }
            }
        }
        }
}

// ═══════════════════════════════════ 找包页 ═══════════════════════════════════
// versionId 由 OtaKernelIndex 按本机内核动态匹配（不同内核用户各取自己的包）
private const val OTA_PART = "boot"

/**
 * 真实下载（荣耀 CDN Range 抽 boot.img）不持有任何界面状态：
 * 回调只把阶段 / 进度 / 结果 dispatch 给 ui-rust，状态与时间线全在 [UiStore]。
 */
internal object DownloadRunner {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main = android.os.Handler(android.os.Looper.getMainLooper())

    private fun onMain(block: () -> Unit) { main.post(block) }

    fun start(ctx: Context) {
        val app = ctx.applicationContext
        scope.launch {
            val matchedVid = OtaKernelIndex.current?.versionId
            if (matchedVid == null) {
                onMain { UiStore.downloadFail("未找到匹配的内核包，请更新内核索引") }
                return@launch
            }
            HonorOtaDownloader.fetch(app, matchedVid, OTA_PART,
                object : HonorOtaDownloader.Callback {
                    override fun onPhase(phase: String) { onMain { UiStore.downloadStatus(phase) } }
                    override fun onProgress(done: Long, total: Long, speedBps: Double) {
                        onMain { UiStore.downloadProgress(done, total.coerceAtLeast(1L), speedBps) }
                    }
                    override fun onDone(result: HonorOtaDownloader.Result) {
                        onMain {
                            UiStore.downloadComplete(
                                "已保存 " + result.displayName + " · " + (result.size / 1048576) + " MB",
                                "Download/ExtractKit",
                                result.kernel,
                            )
                        }
                    }
                    override fun onError(message: String) { onMain { UiStore.downloadFail(message) } }
                })
        }
    }
}

/** ui-rust 的 tab 与界面底栏一一对应；tab 由 UiStore 持有，切页不丢状态。 */
internal fun UiTab.toMainTab(): MainTab = when (this) {
    UiTab.HOME -> MainTab.HOME
    UiTab.CALIBRATION -> MainTab.CALIB
    UiTab.FIND -> MainTab.FIND
    UiTab.THANKS -> MainTab.THANKS
}

internal fun MainTab.toUiTab(): UiTab = when (this) {
    MainTab.HOME -> UiTab.HOME
    MainTab.CALIB -> UiTab.CALIBRATION
    MainTab.FIND -> UiTab.FIND
    MainTab.THANKS -> UiTab.THANKS
}

// ── 找包页动效，对应网页 ek-mainui.html ──
//   #matchBtn  子元素 .15s 淡出 + .25s scale(.7)；34×34 环形 stroke-dashoffset 1.1s cubic-bezier(.4,0,.2,1)
//   结果卡      morph：transform .58s cubic-bezier(.34,1.4,.5,1) + opacity .4s（起点为匹配按钮位置）
//   #dlGo      enter = dlEnter .5s cubic-bezier(.34,1.56,.64,1) delay .48s；.loading 收成 56×56 正圆；
//              .done 对勾 scale(.3)→1 .45s cubic-bezier(.34,1.56,.64,1)；exit = 同曲线 reverse .62s
//              退场期玻璃换成静态色（不重采样 backdrop），槽位高度同步收缩，摘除不瞬移。
//   进度条      width .25s linear
//   所有状态与时钟都在 ui-rust；这里只渲染，切页不丢、已退场不重现。

/**
 * 9.649 · Shape Morph：匹配胶囊与结果卡是同一个玻璃表面（同一个 Box、同一个 outline）。
 * animateFloatAsState 只改真实布局的宽、高、圆角和内容揭示度，不交换节点、不做替身淡入。
 * 外层 Box 负责玻璃与阴影，并用当前圆角裁切；内层用标准 Layout 测量、摆放胶囊和结果正文。
 * 正文由同一个子布局正常重组，不能再用 SubcomposeLayout 的手动子组合（9.650 真机冻结根因）。
 */
@Composable
private fun ColumnScope.FindMorphSurface(
    backdrop: com.kyant.backdrop.Backdrop,
    matched: Boolean,
    matching: Boolean,
    morph: Float,
    radiusMorph: Float,
    reducedMotion: Boolean,
    onMatch: () -> Unit,
    result: @Composable ColumnScope.() -> Unit,
) {
    val density = LocalDensity.current
    val fade by animateFloatAsState(
        targetValue = if (matching || matched) 0f else 1f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else tween(GlassMotion.FADE_MS, easing = GlassMotion.EASE_OUT),
        label = "matchFade",
    )
    val shrink by animateFloatAsState(
        targetValue = if (matching || matched) 0.7f else 1f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else GlassMotion.state(),
        label = "matchShrink",
    )
    val ring by animateFloatAsState(
        targetValue = if (matching) 1f else 0f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap() else UiTiming.matchRing(),
        label = "matchRing",
    )
    val px = with(density) { (25.dp + (15.dp - 25.dp) * radiusMorph.coerceIn(0f, 1f)).toPx() }
    val surfaceShape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    val pillW = 168.dp
    val pillH = 50.dp
    val pillWpx = with(density) { pillW.toPx() }.roundToInt()
    val pillHpx = with(density) { pillH.toPx() }.roundToInt()
    val track = TabPal.row
    val ok = TabOk
    // 表面在匹配后要禁用点击；禁用态不能给整块玻璃乘透明度（见 GlassPress），否则黑字发灰。
    Box(
        Modifier.align(Alignment.CenterHorizontally)
            // 形变全程使用同一种实时玻璃：中途切 static 会抽掉 blur/lens，卡面会突然变平、变灰。
            .glassFlat(backdrop, surfaceShape)
            .glassClickable(enabled = !matched && !matching, onClick = onMatch),
    ) {
        // 圆角裁切统一由外层玻璃的 placeWithLayer(clip=true, shape=surfaceShape) 完成，
        // 不给内容再叠一层重复的 shaped graphicsLayer。
        // 标准 Layout：子内容正常参与组合与重组，圆角裁切仍由外层 placeWithLayer 统一完成。
        // 收起时不组合结果正文，避免隐藏文字进入无障碍树；展开后按最终整宽测量，形变中不重新换行。
        Layout(content = {
            Box(Modifier.width(pillW).height(pillH), contentAlignment = Alignment.Center) {
                Row(
                    Modifier.padding(horizontal = 24.dp).alpha(fade)
                        .graphicsLayer { scaleX = shrink; scaleY = shrink },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Image(painterResource(R.drawable.ic_match), null, Modifier.size(18.dp),
                        contentScale = ContentScale.Fit, colorFilter = ColorFilter.tint(TabSub))
                    Spacer(Modifier.width(8.dp))
                    Text("匹配全量包", fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, color = TabInk, maxLines = 1)
                }
                if (matching || matched) {
                    Canvas(Modifier.size(34.dp).graphicsLayer {
                        alpha = if (matched) 1f - morph.coerceIn(0f, 1f) else 1f
                    }) {
                        val stroke = 3.dp.toPx()
                        val r = size.minDimension / 2f - stroke / 2f
                        drawCircle(color = track, radius = r, style = Stroke(width = stroke))
                        drawArc(
                            color = ok,
                            startAngle = -90f,
                            sweepAngle = 360f * ring,
                            useCenter = false,
                            topLeft = androidx.compose.ui.geometry.Offset(stroke / 2f, stroke / 2f),
                            size = androidx.compose.ui.geometry.Size(size.width - stroke, size.height - stroke),
                            style = Stroke(width = stroke, cap = androidx.compose.ui.graphics.StrokeCap.Round),
                        )
                    }
                }
            }
            if (matched || morph > 0f) {
                Box(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.fillMaxWidth().padding(horizontal = 15.dp, vertical = 12.dp),
                        content = result,
                    )
                }
            }
        }) { measurables, constraints ->
            val pillPlaceable = measurables.first().measure(Constraints.fixed(pillWpx, pillHpx))
            val resultPlaceable = measurables.getOrNull(1)?.measure(Constraints.fixedWidth(constraints.maxWidth))
            val widthPx = pillWpx + (constraints.maxWidth - pillWpx).coerceAtLeast(0) * morph.coerceIn(0f, 1f)
            val targetH = maxOf(resultPlaceable?.height ?: 0, pillHpx)
            val heightPx = pillHpx + (targetH - pillHpx) * morph.coerceIn(0f, 1f)
            val w = widthPx.roundToInt().coerceIn(constraints.minWidth, constraints.maxWidth)
            val h = heightPx.roundToInt().coerceIn(constraints.minHeight, constraints.maxHeight)
            layout(w, h) {
                pillPlaceable.place(((w - pillWpx) / 2f).roundToInt().coerceAtLeast(0), 0)
                resultPlaceable?.place(0, 0)
            }
        }
    }
}

@Composable
private fun DlCapsule(
    backdrop: com.kyant.backdrop.Backdrop,
    reveal: Boolean,
    visible: Boolean,
    running: Boolean,
    done: Boolean,
    exiting: Boolean,
    collapse: Boolean = false,
    failed: Boolean,
    idleLabel: String,
    wideWidth: Dp,
    onClick: () -> Unit,
) {
    val reducedMotion = LocalGlassReducedMotion.current
    val capSpec = when {
        reducedMotion -> androidx.compose.animation.core.snap<Float>()
        exiting -> GlassMotion.exit()
        else -> GlassMotion.enter()
    }
    val sizeSpec = when {
        reducedMotion -> androidx.compose.animation.core.snap<androidx.compose.ui.unit.Dp>()
        exiting -> tween<androidx.compose.ui.unit.Dp>(GlassMotion.EXIT_MS, easing = GlassMotion.EASE_OUT)
        else -> tween<androidx.compose.ui.unit.Dp>(GlassMotion.ENTER_MS, easing = GlassMotion.EASE_DRAWER)
    }
    val cap = animateFloatAsState(
        // 不再与卡片同一帧抢跑。退场仍由 exiting 独立驱动。
        targetValue = if (reveal && visible && !exiting && !collapse) 1f else 0f,
        animationSpec = capSpec,
        label = "dlCap",
    )
    // 尺寸变化与透明度同曲线：不产生 >1 的回弹，也不会把圆角逐帧重建。
    val width by animateDpAsState(
        targetValue = if (collapse) 0.dp else if (running) 56.dp else wideWidth,
        animationSpec = sizeSpec,
        label = "dlWidth",
    )
    val height by animateDpAsState(
        targetValue = if (collapse) 0.dp else if (running) 56.dp else 50.dp,
        animationSpec = sizeSpec,
        label = "dlHeight",
    )
    // 半径逐帧动画会让 drawBackdrop 每帧重建 outline；胶囊圆角恒为短边一半，改 CapsuleShape 后零重建。
    val loadFade by animateFloatAsState(
        targetValue = if (running) 0f else 1f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else tween(GlassMotion.FADE_MS, easing = GlassMotion.EASE_OUT),
        label = "dlLoadFade",
    )
    val loadScale by animateFloatAsState(
        targetValue = if (running) 0.8f else 1f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else GlassMotion.state(),
        label = "dlLoadScale",
    )
    // 进度环在下载态始终可见：减弱动态时不做延时/缩放，仍保留真实任务进度。
    val ringFade by animateFloatAsState(
        targetValue = if (running) 1f else 0f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else tween(GlassMotion.FADE_MS, easing = GlassMotion.EASE_OUT),
        label = "dlRingFade",
    )
    val check by animateFloatAsState(
        targetValue = if (done) 1f else 0f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else GlassMotion.toastIn(),
        label = "dlCheck",
    )
    // 无限旋转只在正常运行；系统关闭动画/减弱动态时冻结为静态圆弧，任务本身不受影响。
    val angle = if (reducedMotion) {
        0f
    } else {
        val spin = rememberInfiniteTransition(label = "dlSpin")
        val turn by spin.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(tween(900, easing = LinearEasing)),
            label = "dlAngle",
        )
        turn
    }
    val shape = remember { com.kyant.shapes.CapsuleShape() }
    val track = TabPal.row
    val ok = TabOk
    val label = when {
        done -> "已完成"
        running -> "下载中"
        failed -> "重试下载"
        else -> idleLabel
    }
    Box(
        Modifier
            .revealLayer(cap)
            .width(width).height(height)
            // blur/lens 从第一帧到最后都保持开启：透明度、位移、缩放只改外层图层，
            // 不能靠中途切换 static 来改变材质，否则胶囊会先像实色再突然变回玻璃。
            .then(Modifier.glass(backdrop, shape))
            .then(if (done) Modifier.border(1.dp, ok, shape) else Modifier)
            .glassClickable(enabled = !running && !done, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        if (running) {
            Canvas(Modifier.size(24.dp).alpha(ringFade)) {
                val stroke = 2.5.dp.toPx()
                drawCircle(color = track, radius = size.minDimension / 2f - stroke / 2f, style = Stroke(width = stroke))
                drawArc(
                    color = ok,
                    startAngle = angle - 90f,
                    sweepAngle = 110f,
                    useCenter = false,
                    topLeft = androidx.compose.ui.geometry.Offset(stroke / 2f, stroke / 2f),
                    size = androidx.compose.ui.geometry.Size(size.width - stroke, size.height - stroke),
                    style = Stroke(width = stroke, cap = androidx.compose.ui.graphics.StrokeCap.Round),
                )
            }
        } else {
            Row(
                Modifier.padding(horizontal = 14.dp).alpha(loadFade)
                    .graphicsLayer { scaleX = loadScale; scaleY = loadScale },
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val iconScale = if (done) 0.3f + 0.7f * check else 1f
                Image(
                    painterResource(if (done) R.drawable.ic_check else R.drawable.ic_download), null,
                    Modifier.size(18.dp).graphicsLayer { scaleX = iconScale; scaleY = iconScale },
                    contentScale = ContentScale.Fit,
                    colorFilter = ColorFilter.tint(if (done) ok else TabSub),
                )
                Spacer(Modifier.width(8.dp))
                Text(label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold,
                    color = if (done) ok else TabInk, maxLines = 1)
            }
        }
    }
}

@Composable
internal fun TabFind(
    backdrop: com.kyant.backdrop.Backdrop,
    headerBackdrop: top.yukonga.miuix.kmp.blur.LayerBackdrop,
    device: String,
    kernel: String,
) {
    val ctx = LocalContext.current
    val d = UiStore.view.download
    val matched = d.matched
    val otaEntry = remember(kernel) { OtaKernelIndex.match(ctx, kernel) }
    val reducedMotion = LocalGlassReducedMotion.current
    // 几何形变不越过终态，逐帧只增不减；仍只在正向动画真正结束时才放出下载胶囊，
    // 反向或中途取消不算落位，这样下载按钮的入场不会反向推动上面的卡片。
    val morphLanded = remember { androidx.compose.runtime.mutableStateOf(matched) }
    LaunchedEffect(matched) { if (!matched) morphLanded.value = false }
    val morph by animateFloatAsState(
        targetValue = if (matched) 1f else 0f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap() else GlassMotion.shapeMorph(),
        label = "resultMorph",
        finishedListener = { if (matched) morphLanded.value = true },
    )
    val radiusMorph by animateFloatAsState(
        targetValue = if (matched) 1f else 0f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap() else GlassMotion.shapeRadius(),
        label = "resultRadius",
    )
    val revealDownload = matched && (reducedMotion || morphLanded.value)
    val pct by animateFloatAsState(
        targetValue = d.percent / 100f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap() else UiTiming.progressBar(),
        label = "dlProgress",
    )
    val findScroll = rememberScrollState()
     Column(Modifier.fillMaxSize().verticalScroll(findScroll).padding(bottom = 120.dp)) {
         Spacer(Modifier.height(with(LocalDensity.current) { WindowInsets.systemBars.getTop(LocalDensity.current).toDp() } + 64.dp + 24.dp))
         SectionHead("找包", "", findScroll, backdrop = headerBackdrop)
        RoundedBox(backdrop) {
            CardCap("本机 · 设备与内核")
            Spacer(Modifier.height(4.dp))
            InfoRow(device, (otaEntry?.version ?: "?") + " · HONOR")
            Spacer(Modifier.height(8.dp))
            InfoRow("内核", kernel)
        }
        Spacer(Modifier.height(14.dp))
        // 单节点形变：胶囊在未匹配时是按钮，匹配后同一块玻璃向下长成结果卡。
        FindMorphSurface(
            backdrop = backdrop,
            matched = matched,
            matching = d.matching,
            morph = morph,
            radiusMorph = radiusMorph,
            reducedMotion = reducedMotion,
            onMatch = { UiStore.beginMatch() },
        ) {
            CardCap("匹配结果 · boot.img · " + (otaEntry?.sizeGb ?: "?"))
            Spacer(Modifier.height(4.dp))
            InfoRow((otaEntry?.modelCode ?: "?") + "-AN00 · " + (otaEntry?.version ?: "?"),
                "version_id " + (otaEntry?.versionId ?: "?") + " · patch " + (otaEntry?.patch ?: "?") + " · " + (otaEntry?.sizeGb ?: "?"), "命中")
            Spacer(Modifier.height(8.dp))
            InfoRow("boot.img", "保存到 Download/ExtractKit · version_id " + (otaEntry?.versionId ?: "?"))
            if (d.started) {
                Spacer(Modifier.height(10.dp))
                Box(Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp))
                    .background(TabPal.row)) {
                    Box(Modifier.fillMaxWidth(fraction = pct.coerceIn(0f, 1f))
                        .fillMaxHeight().clip(RoundedCornerShape(4.dp)).background(TabOk))
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("%.1f%%".format(d.percent), fontSize = 12.sp, color = TabSub,
                        fontFamily = FontFamily.Monospace)
                    Text(d.speedText, fontSize = 12.sp, color = TabOk,
                        fontFamily = FontFamily.Monospace)
                }
                if (d.status.isNotEmpty()) Text(d.status, fontSize = 11.sp, color = TabSub)
                d.error?.let {
                    Spacer(Modifier.height(6.dp))
                    Text("失败：" + it, fontSize = 11.sp, color = Color(0xFFFF6B6B))
                }
                d.resultTitle?.let {
                    Spacer(Modifier.height(6.dp))
                    Text(it, fontSize = 11.sp, color = TabOk)
                }
            }
        }
        if (matched) {
            // 需求2：一旦点了某个下载，另一个胶囊 collapse 到 0 宽（选中者自然居中）；
            // 下载完成后选中的也 collapse，整段槽位随之收起。null=尚未选择，双按钮并列。
            val selected = remember { mutableStateOf<Int?>(null) } // 0=全量, 1=boot
            LaunchedEffect(matched) { if (!matched) selected.value = null }
            val fullChosen = selected.value == 0
            val bootChosen = selected.value == 1
            val fullGone = fullChosen && FullOtaRunner.complete
            val bootGone = bootChosen && d.complete
            val fullCollapse = (selected.value != null && !fullChosen) || fullGone
            val bootCollapse = (selected.value != null && !bootChosen) || bootGone
            val anyDownloadVisible = !fullCollapse || !bootCollapse
            Spacer(Modifier.height(14.dp))
            // 卡外独立下载胶囊：组合常驻但 cap 由 revealDownload 放行，等表面落位才从下方抽屉式入场。
            val slotH by animateDpAsState(
                targetValue = if (d.visible && revealDownload && anyDownloadVisible) 50.dp else 0.dp,
                animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
                    else if (!d.visible) tween(GlassMotion.EXIT_MS, easing = GlassMotion.EASE_OUT)
                    else tween(GlassMotion.ENTER_MS, easing = GlassMotion.EASE_OUT),
                label = "dlgoSlot",
            )
            Box(
                Modifier.align(Alignment.CenterHorizontally).height(slotH),
                contentAlignment = Alignment.Center,
            ) {
                if (d.visible) {
                    // 整包状态在 FullOtaRunner（boot 的仍在 UiStore 的 download 槽，互不影响）。
                    Row(
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        DlCapsule(
                            backdrop = backdrop,
                            reveal = revealDownload,
                            visible = true,
                            running = FullOtaRunner.running,
                            done = FullOtaRunner.complete,
                            exiting = false,
                            collapse = fullCollapse,
                            failed = FullOtaRunner.error != null,
                            idleLabel = if (FullOtaRunner.error != null) "重试全量包" else "下载全量包",
                            wideWidth = 156.dp,
                        ) {
                            when {
                                FullOtaRunner.running -> FullOtaRunner.cancel()
                                FullOtaRunner.complete -> FullOtaRunner.dismissResult()
                                else -> {
                                    selected.value = 0
                                    UiStore.toast("开始下载全量包")
                                    FullOtaRunner.start(ctx)
                                }
                            }
                        }
                        DlCapsule(
                            backdrop = backdrop,
                            reveal = revealDownload,
                            visible = d.visible,
                            running = d.running,
                            done = d.complete,
                            exiting = d.exiting,
                            collapse = bootCollapse,
                            failed = d.failed,
                            idleLabel = "下载 boot.img",
                            wideWidth = 156.dp,
                        ) {
                            when {
                                d.failed -> if (UiStore.resetDownload() && UiStore.matchPackage() && UiStore.beginDownload()) {
                                    selected.value = 1
                                    UiStore.toast("开始下载 boot.img")
                                    DownloadRunner.start(ctx)
                                }
                                !d.started -> if (UiStore.beginDownload()) {
                                    selected.value = 1
                                    UiStore.toast("开始下载 boot.img")
                                    DownloadRunner.start(ctx)
                                }
                                else -> Unit
                            }
                        }
                    }
                }
            }
            // 整包的进度 / 失败原因单独一行：boot 那条进度条只反映 boot.img 这一段。
            if (d.visible && (FullOtaRunner.running || FullOtaRunner.complete || FullOtaRunner.error != null)) {
                Spacer(Modifier.height(8.dp))
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            if (FullOtaRunner.running) "整包 %.2f%%".format(FullOtaRunner.percent)
                            else if (FullOtaRunner.complete) "整包已保存" else "整包下载失败",
                            fontSize = 12.sp, color = TabSub, fontFamily = FontFamily.Monospace,
                        )
                        Text(
                            if (FullOtaRunner.running) FullOtaRunner.speedText
                            else if (FullOtaRunner.complete) "%.2f GB".format(FullOtaRunner.total / 1073741824.0)
                            else "",
                            fontSize = 12.sp, color = if (FullOtaRunner.error != null) Color(0xFFFF6B6B) else TabOk,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                    val line = FullOtaRunner.error ?: FullOtaRunner.status
                    if (line.isNotEmpty()) {
                        Spacer(Modifier.height(4.dp))
                        Text(line, fontSize = 11.sp, color = TabSub, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}
// ═══════════════════════════════════ 致谢页 ═══════════════════════════════════
private data class SourceLink(val label: String, val url: String)
private val SOURCES = listOf(
    SourceLink("woshigenm/CVE-2026-99491", "https://github.com/woshigenm/CVE-2026-99491"),
    SourceLink("Aoki-Shinshi/CVE-2026-99235", "https://github.com/Aoki-Shinshi/CVE-2026-99235"),
    SourceLink("Aoki-Shinshi/CVE-2026-53361", "https://github.com/Aoki-Shinshi/CVE-2026-53361"),
    SourceLink("AwesomeHyper/CVE-2026-143204", "https://github.com/AwesomeHyper/CVE-2026-143204"),
    SourceLink("lovelisy/honor-img", "https://github.com/lovelisy/honor-img"),
)

@Composable
internal fun TabThanks(backdrop: com.kyant.backdrop.Backdrop, headerBackdrop: top.yukonga.miuix.kmp.blur.LayerBackdrop) {
    val ctx = LocalContext.current
    val thanksScroll = rememberScrollState()
     Column(Modifier.fillMaxSize().verticalScroll(thanksScroll).padding(bottom = 120.dp)) {
         Spacer(Modifier.height(with(LocalDensity.current) { WindowInsets.systemBars.getTop(LocalDensity.current).toDp() } + 64.dp + 24.dp))
         SectionHead("致谢", "", thanksScroll, backdrop = headerBackdrop)
        // 上游 · 漏洞提取仓（GitHub 图标 + 纯文本，可点击）
        RoundedBox(backdrop) {
            CardCap("上游 · 漏洞提取仓")
            SOURCES.forEachIndexed { i, s ->
                Spacer(Modifier.height(4.dp))
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 50.dp).clip(RoundedCornerShape(12.dp)).glassClickable {
                        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(s.url))) }
                    },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Image(painterResource(R.drawable.ic_github), null, Modifier.size(20.dp),
                        contentScale = ContentScale.Fit, colorFilter = ColorFilter.tint(TabSub))
                    Spacer(Modifier.width(12.dp))
                    Text(s.label, fontSize = 14.sp, color = TabInk, maxLines = 1,
                        overflow = TextOverflow.Ellipsis)
                }
                if (i != SOURCES.lastIndex) Box(Modifier.fillMaxWidth().height(1.dp).background(TabPal.divider))
            }
        }
        Spacer(Modifier.height(18.dp))
        // 酷安 · testers
        RoundedBox(backdrop) {
            CardCap("酷安 · testers")
            Spacer(Modifier.height(8.dp))
            listOf(R.drawable.tester0 to "@璃do",
                R.drawable.tester1 to "@逝雪中的相思", R.drawable.tester2 to "@青木信史",
                R.drawable.tester3 to "@woshigenm").forEach { (av, name) ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(painterResource(av), null, Modifier.size(40.dp).clip(CircleShape),
                        contentScale = ContentScale.Crop)
                    Spacer(Modifier.width(12.dp))
                    Text(name, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = TabInk)
                }
                Spacer(Modifier.height(8.dp))
            }
        }
        Spacer(Modifier.height(18.dp))
        // 特别鸣谢 · AI（三个各自图标）
        RoundedBox(backdrop) {
            CardCap("特别鸣谢 · AI")
            Spacer(Modifier.height(8.dp))
                        // 网页 ai-gpt.svg 是单色（prefers-color-scheme: dark 时纯白），不保留 OpenAI 绿；
            // 这里用 ink 着色跟随主题，其余两个保留品牌色。
            listOf(
                Triple(R.drawable.ic_ai_deepseek, "DeepSeek", false),
                Triple(R.drawable.ic_ai_gpt, "GPT", true),
                Triple(R.drawable.ic_ai_claude, "Claude", false),
            ).forEach { (ic, name, mono) ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painterResource(ic), null,
                        Modifier.size(40.dp),
                        contentScale = ContentScale.Fit,
                        colorFilter = if (mono) ColorFilter.tint(TabInk) else null,
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(name, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = TabInk)
                }
                Spacer(Modifier.height(8.dp))
            }
        }
        Spacer(Modifier.height(22.dp))
        ThanksGlowSignature()
        Spacer(Modifier.height(16.dp))
    }
}

// ═══════════════════════════════════ KSU 玻璃底栏 ═══════════════════════════════════
// 滑动胶囊无描边；参照 DawnUI Gooey Tab Bar，把胶囊的左右边缘分开驱动：
//   前缘 280ms cubic-bezier(.5,0,.2,1) 先走，尾缘延迟 80ms 后用 500ms
//   cubic-bezier(.34,1.56,.64,1) 回弹追上，位移过程中胶囊会短暂拉伸再合拢。
internal const val TAB_BAR_HEIGHT_DP = 64

/** 底栏下沿到屏幕底边的距离：手势条/三键导航都按同一个公式，toast 裁剪线也复用它。 */
@Composable
internal fun tabBarBottomPadding(): Dp {
    val density = LocalDensity.current
    val navInset = WindowInsets.navigationBars.getBottom(density)
    return if (navInset > 0) 8.dp + with(density) { navInset.toDp() } else 28.dp
}

@Composable
internal fun FloatingTabBar(
    backdrop: com.kyant.backdrop.Backdrop,
    current: MainTab,
    onSelect: (MainTab) -> Unit,
) {
    val density = LocalDensity.current
    val bottomPad = tabBarBottomPadding()
    val px = with(density) { 32.dp.toPx() }
    val shape = remember(px) { com.kyant.shapes.RoundedRectShape(px) }
    val entries = MainTab.entries
    val count = entries.size.coerceAtLeast(1)
    val indColor = if (TabPal.night) Color(0x1AFFFFFF) else Color(0x1A000000)
    // 需求5：进软件后先等 1s，底栏再从屏幕底部弹到当前位置。
    val reduceBar = LocalGlassReducedMotion.current
    var barReady by remember { mutableStateOf(reduceBar) }
    LaunchedEffect(Unit) {
        if (!barReady) { kotlinx.coroutines.delay(1000); barReady = true }
    }
    val barOffset by animateDpAsState(
        targetValue = if (barReady) 0.dp else (TAB_BAR_HEIGHT_DP + 40).dp,
        animationSpec = if (reduceBar) androidx.compose.animation.core.snap<androidx.compose.ui.unit.Dp>()
            else tween(480, easing = GlassMotion.EASE_OUT),
        label = "barEnterOffset",
    )
    val barAlpha by animateFloatAsState(
        targetValue = if (barReady) 1f else 0f,
        animationSpec = if (reduceBar) androidx.compose.animation.core.snap<Float>()
            else tween(360, easing = GlassMotion.EASE_OUT),
        label = "barEnterAlpha",
    )
    Box(Modifier.fillMaxSize()) {
        Box(
            Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .padding(start = 28.dp, end = 28.dp, bottom = bottomPad)
                .offset(y = barOffset)
                .alpha(barAlpha),
        ) {
            BoxWithConstraints(
                Modifier
                    .widthIn(max = 420.dp)
                    .fillMaxWidth()
                    .height(TAB_BAR_HEIGHT_DP.dp)
                    .glassBar(backdrop, shape)
                    .border(0.5.dp, TabPal.divider.copy(alpha = TabPal.divider.alpha * 0.5f), RoundedCornerShape(32.dp))
                    .padding(4.dp),
            ) {
                // 胶囊本体不加额外顶光/描边，保留玻璃表面自身的明暗层次。
                val indW = maxWidth / count
                val idx = current.ordinal.coerceIn(0, count - 1)
                val reducedMotion = LocalGlassReducedMotion.current
                // 左右内缩量分别做动画：向右移动时右边先到、左边后跟；向左时反之。
                // 系统关闭动画时胶囊直接落到目标格，不再拉伸或回弹。
                val worm = androidx.compose.animation.core.updateTransition(targetState = idx, label = "tabWorm")
                val leftInset by worm.animateDp(
                    transitionSpec = {
                        if (reducedMotion) androidx.compose.animation.core.snap()
                        else if (targetState > initialState) GlassMotion.tabTrail()
                        else GlassMotion.tabLead()
                    },
                    label = "tabLeftInset",
                ) { state -> indW * state }
                val rightInset by worm.animateDp(
                    transitionSpec = {
                        if (reducedMotion) androidx.compose.animation.core.snap()
                        else if (targetState > initialState) GlassMotion.tabLead()
                        else GlassMotion.tabTrail()
                    },
                    label = "tabRightInset",
                ) { state -> indW * (count - 1 - state) }
                val pillX = if (reducedMotion) indW * idx else leftInset
                val pillW = if (reducedMotion) indW else (maxWidth - leftInset - rightInset).coerceIn(0.dp, maxWidth)
                Box(
                    Modifier
                        .offset(x = pillX)
                        .width(pillW)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(28.dp))
                        .background(indColor),
                )
                Row(Modifier.fillMaxSize()) {
                    entries.forEach { tab ->
                        val selected = tab == current
                        val tint by androidx.compose.animation.animateColorAsState(
                            targetValue = if (selected) TabInk else TabSub,
                            animationSpec = tween(GlassMotion.STATE_MS, easing = GlassMotion.EASE_STATE),
                            label = "tabTint",
                        )
                        Box(
                            Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clip(RoundedCornerShape(28.dp))
                                .glassClickable(onClick = { onSelect(tab) }),
                            contentAlignment = Alignment.Center,
                        ) {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.Center,
                            ) {
                                Image(
                                    painterResource(tab.icon), null,
                                    Modifier.size(22.dp),
                                    contentScale = ContentScale.Fit,
                                    colorFilter = ColorFilter.tint(tint),
                                )
                                Spacer(Modifier.height(3.dp))
                                Text(tab.label, fontSize = 11.sp, lineHeight = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1,
                                    color = tint)
                            }
                        }
                    }
                }
            }
        }
    }
}
