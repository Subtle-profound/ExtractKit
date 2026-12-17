package com.extractkit.app

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kyant.backdrop.Backdrop
import com.kyant.shapes.RoundedRectShape
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

/** 免责声明条款版本。条款有实质修改时 +1：老用户下次启动会重新看到并确认。 */
internal const val DISCLAIMER_VERSION = 1
internal const val DISCLAIMER_PREFS = "legal"
internal const val DISCLAIMER_KEY = "accepted_disclaimer_version"

/** 已同意版本 >= 当前版本才放行；旧版本同意记录不能跳过新版声明。 */
internal fun disclaimerAccepted(savedVersion: Int, current: Int = DISCLAIMER_VERSION): Boolean =
    savedVersion >= current

private data class DisclaimerSection(val no: String, val title: String, val body: String)

private val DISCLAIMER_SECTIONS = listOf(
    DisclaimerSection(
        "01",
        "开源性质与用途",
        "ExtractKit 是一款开源软件，仅面向技术学习、研究和个人实验，不构成任何商业服务、付费承诺、功能保证或对特定结果的承诺。开源仅指源代码可被公开获取、审查与改进，并不代表使用本软件可以免除您应遵守的法律法规或第三方权利。",
    ),
    DisclaimerSection(
        "02",
        "合法与合规使用",
        "您应自行了解并遵守所在国家或地区的法律法规、设备管理规定及第三方条款，仅可在您本人所有或已取得明确授权的设备上使用本软件。严禁将本软件用于任何违法、侵权、破坏或未经授权的用途；因使用、分发或依赖本软件产生的合规责任，由使用者自行承担。",
    ),
    DisclaimerSection(
        "03",
        "使用风险由使用者自担",
        "本软件涉及内核适配、启动镜像解析、内存与提权等底层操作，具有较高技术风险。下载、安装、运行或继续使用，可能导致设备无法正常启动、系统损坏、数据丢失、保修失效、安全能力下降、账号或服务受限以及其他不可预期的后果。请事先完整备份重要数据，并确认您能够独立承担由此产生的全部风险与后果。",
    ),
    DisclaimerSection(
        "04",
        "无任何明示或默示担保",
        "本软件按“现状”及“现有”基础提供，不作任何明示或默示的保证，包括但不限于适销性、特定用途适用性、准确性、完整性、稳定性、不侵权、无中断或无错误。作者、维护者及贡献者不保证本软件兼容所有设备、内核或系统版本，也不保证任何功能必然可用、持续可用或不会造成损害。",
    ),
    DisclaimerSection(
        "05",
        "责任限制与第三方组件",
        "在适用法律允许的最大范围内，使用本软件所造成的一切后果均由使用者自行承担，与作者、维护者及贡献者无关。前述主体不对因下载、安装、使用、无法使用或依赖本软件而产生的任何直接、间接、附带、特殊、惩罚性或后果性损失承担责任，包括但不限于设备损坏、数据丢失、数据泄露、业务中断、利润或商誉损失以及第三方索赔，即使已被告知此类损害可能发生。上述限制不排除或限制依据适用法律不得排除或限制的责任。本软件如包含第三方开源组件，各组件适用其原许可条款，相关权利与义务以相应许可文本为准。",
    ),
    DisclaimerSection(
        "06",
        "风险认知与同意",
        "继续使用前，请确认您已充分阅读、理解并同意上述全部内容，自愿承担使用本软件的一切风险与后果。如您不同意其中任何部分，请立即退出并停止使用、卸载本软件。本声明不构成法律意见；如具体条款与您所在地的强制性法律规定冲突，以该法律规定为准，其余条款仍按其最大可能效力继续适用。",
    ),
)

/**
 * 首次启动 / 条款升版时的全屏告知门槛。
 * 主界面已在底层准备好，遮罩层盖在上面：拖动确认后卡片淡出、主界面直接露出，不再二次进场。
 */
@Composable
internal fun DisclaimerGate(
    accepted: Boolean,
    backdrop: Backdrop,
    onAccepted: () -> Unit,
) {
    var reveal by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        // 先让遮罩落在屏幕上，再从下一帧开始卡片浮入，避免冷启动时闪一下主界面。
        withFrameNanos { }
        reveal = true
    }
    val pal = paletteFor(EkTheme.mixCoarse)
    val dim = pal.scrim
    val reducedMotion = LocalGlassReducedMotion.current

    Box(Modifier.fillMaxSize()) {
        // 有已同意记录时两个可见性都为 false，不参与绘制也不拦截触摸。
        AnimatedVisibility(
            visible = !accepted,
            enter = fadeIn(animationSpec = tween(if (reducedMotion) 100 else GlassMotion.ENTER_MS, easing = GlassMotion.EASE_OUT)),
            exit = fadeOut(animationSpec = tween(if (reducedMotion) 80 else GlassMotion.EXIT_MS, easing = GlassMotion.EASE_OUT)),
        ) {
            Box(
                Modifier
                    .fillMaxSize()
                    .background(dim),
            )
        }
        AnimatedVisibility(
            visible = reveal && !accepted,
            // 9.647：告知卡淡入 320ms，缩放 .975→1 由轻弹簧落位；退出 240ms 同向 ease-out，略缩到 .985。
            // 减弱动态时只做短淡入淡出、不缩放，且不延迟首帧。
            enter = if (reducedMotion) {
                fadeIn(animationSpec = tween(100, easing = GlassMotion.EASE_OUT))
            } else {
                fadeIn(animationSpec = GlassMotion.enter()) +
                    scaleIn(initialScale = 0.975f, animationSpec = GlassMotion.buttonLift())
            },
            exit = if (reducedMotion) {
                fadeOut(animationSpec = tween(80, easing = GlassMotion.EASE_OUT))
            } else {
                fadeOut(animationSpec = GlassMotion.exit()) +
                    scaleOut(targetScale = 0.985f, animationSpec = GlassMotion.exit())
            },
        ) {
            Box(
                Modifier
                    .fillMaxSize()
                    // 卡片外的空白也吸收点击：免责层盖住主界面期间，下面的按钮一律不接收触摸。
                    .pointerInput(Unit) { detectTapGestures { } }
                    .windowInsetsPadding(WindowInsets.statusBars)
                    .windowInsetsPadding(WindowInsets.navigationBars)
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                DisclaimerCard(
                    backdrop = backdrop,
                    pal = pal,
                    onAccepted = onAccepted,
                )
            }
        }
    }
}

@Composable
private fun DisclaimerCard(
    backdrop: Backdrop,
    pal: EkPalette,
    onAccepted: () -> Unit,
) {
    val density = LocalDensity.current
    val cornerPx = with(density) { 30.dp.toPx() }
    val shape = remember(cornerPx) { RoundedRectShape(cornerPx) }
    // 直接沿用主界面的卡片玻璃与主题色板：同一套 blur/lens、表面叠色、描边和文字层级，
    // 日间是浅色磨砂、夜间是暗色磨砂，不再给免责声明单独造一套配色。
    val accent = if (pal.night) Color(0xFF66E8D6) else Color(0xFF0A7F73)
    val ink = pal.ink
    val body = pal.ink.copy(alpha = 0.86f)
    val muted = pal.sub
    val faint = pal.sub
    val scrollState = rememberScrollState()

    Column(
        Modifier
            .fillMaxWidth()
            .fillMaxHeight()
            // 和首页 GlassGroup 使用同一个玻璃实现与同一个取样源。
            .glass(backdrop, shape)
            .pointerInput(Unit) { detectTapGestures { } },
    ) {
        // ── 标题区 ──
        Column(Modifier.padding(start = 24.dp, end = 24.dp, top = 21.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                BrandMark(night = pal.night)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "EXTRACTKIT",
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 2.2.sp,
                        color = accent,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        "首次使用告知",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = ink,
                    )
                }
            }
            Spacer(Modifier.height(19.dp))
            Text(
                "免责声明",
                fontSize = 32.sp,
                lineHeight = 38.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.2).sp,
                color = ink,
            )
            Spacer(Modifier.height(5.dp))
            Text(
                "使用条款与风险告知",
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 0.7.sp,
                color = accent,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                "欢迎使用 ExtractKit。本软件是一款开源的学习与实验工具，请在充分了解以下内容后继续。",
                fontSize = 13.sp,
                lineHeight = 20.sp,
                color = body,
            )
            Spacer(Modifier.height(15.dp))
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(pal.divider),
            )
        }

        // ── 条款正文：独占一段高度的滚动区，标题与确认条始终留在屏内 ──
        Box(Modifier.weight(1f).fillMaxWidth()) {
            Column(
                Modifier
                    .fillMaxSize()
                    .verticalScroll(scrollState)
                    .padding(start = 24.dp, end = 21.dp, top = 16.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(17.dp),
            ) {
                DISCLAIMER_SECTIONS.forEach { section ->
                    DisclaimerBlock(section, accent, ink, body)
                }
            }
        }

        // ── 底部固定确认条 ──
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 22.dp)
                .padding(bottom = 19.dp),
        ) {
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(pal.divider),
            )
            Spacer(Modifier.height(13.dp))
            Text(
                "拖动滑块至末端，即表示您已阅读并同意本声明",
                modifier = Modifier.fillMaxWidth(),
                fontSize = 12.sp,
                lineHeight = 17.sp,
                fontWeight = FontWeight.Medium,
                color = muted,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(11.dp))
            ConsentSlider(
                night = pal.night,
                accent = accent,
                onConfirmed = onAccepted,
            )
            Spacer(Modifier.height(9.dp))
            Text(
                "如不同意，请直接退出应用",
                modifier = Modifier.fillMaxWidth(),
                fontSize = 11.sp,
                color = faint,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun DisclaimerBlock(section: DisclaimerSection, accent: Color, ink: Color, body: Color) {
    Row(verticalAlignment = Alignment.Top) {
        Box(
            Modifier
                .padding(top = 0.5.dp)
                .size(26.dp)
                .clip(CircleShape)
                .background(accent.copy(alpha = 0.12f))
                .border(1.dp, accent.copy(alpha = 0.22f), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                section.no,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                color = accent,
                letterSpacing = 0.2.sp,
            )
        }
        Spacer(Modifier.width(11.dp))
        Column(Modifier.weight(1f)) {
            Text(
                section.title,
                fontSize = 15.sp,
                lineHeight = 21.sp,
                fontWeight = FontWeight.SemiBold,
                color = ink,
                letterSpacing = 0.1.sp,
            )
            Spacer(Modifier.height(5.dp))
            Text(
                section.body,
                fontSize = 13.5.sp,
                lineHeight = 22.sp,
                color = body,
                letterSpacing = 0.1.sp,
            )
        }
    }
}

@Composable
private fun BrandMark(night: Boolean) {
    val top = if (night) Color(0xFF20B6A4) else Color(0xFF0E9789)
    val bottom = if (night) Color(0xFF5A6CFF) else Color(0xFF3F54D4)
    Box(
        Modifier
            .size(46.dp)
            .shadow(8.dp, RoundedCornerShape(15.dp), clip = false)
            .clip(RoundedCornerShape(15.dp))
            .background(Brush.linearGradient(listOf(top, bottom)))
            .border(1.dp, Color.White.copy(alpha = 0.24f), RoundedCornerShape(15.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(25.dp)) {
            val w = size.width
            val h = size.height
            val stroke = Stroke(width = 1.9.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            val shield = Path().apply {
                moveTo(w * 0.50f, h * 0.07f)
                lineTo(w * 0.89f, h * 0.21f)
                lineTo(w * 0.89f, h * 0.47f)
                cubicTo(w * 0.89f, h * 0.70f, w * 0.70f, h * 0.87f, w * 0.50f, h * 0.94f)
                cubicTo(w * 0.30f, h * 0.87f, w * 0.11f, h * 0.70f, w * 0.11f, h * 0.47f)
                lineTo(w * 0.11f, h * 0.21f)
                close()
            }
            drawPath(shield, Color.White.copy(alpha = 0.94f), style = stroke)
            val check = Path().apply {
                moveTo(w * 0.31f, h * 0.51f)
                lineTo(w * 0.45f, h * 0.65f)
                lineTo(w * 0.70f, h * 0.36f)
            }
            drawPath(check, Color.White, style = stroke)
        }
    }
}

/**
 * DawnUI「Swipe Confirm」的原生 Compose 版：白钮拖到轨道尽头，箭头弹性变成勾，填充铺满整条轨道后回调。
 * 没有自动演示循环；不拖动时只在提示文字尾部做一次轻推，真正的确认只能由用户的拖动（或无障碍点击）触发。
 */
@Composable
private fun ConsentSlider(
    night: Boolean,
    accent: Color,
    onConfirmed: () -> Unit,
) {
    val density = LocalDensity.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val trackH = 58.dp
    val knobD = 48.dp
    val pad = 5.dp
    val trackPx = with(density) { trackH.toPx() }
    val knobPx = with(density) { knobD.toPx() }
    val padPx = with(density) { pad.toPx() }
    val reducedMotion = LocalGlassReducedMotion.current

    // 参考稿的深色轨道：白钮、薄荷填充和提示文字在昼夜两张玻璃上都清晰。
    val railColor = if (night) Color(0xFF252D3E) else Color(0xFF1D2636)
    val railEdge = if (night) Color(0x38FFFFFF) else Color(0x2EFFFFFF)
    val railAccent = if (night) accent else Color(0xFF57D9C8)
    val railHint = if (night) Color(0xFFB7C1D2) else Color(0xFFD5DCE8)
    var widthPx by remember { mutableIntStateOf(0) }
    // 行程不含两侧留白：滑到尽头时旋钮右缘与轨道右内缘对齐，不会顶出胶囊。
    val maxTravelPx = (widthPx - padPx * 2f - knobPx).coerceAtLeast(0f)
    val offset = remember { Animatable(0f) }
    var confirmed by remember { mutableStateOf(false) }

    fun confirm() {
        if (confirmed) return
        confirmed = true
        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        scope.launch {
            if (reducedMotion) {
                offset.snapTo(maxTravelPx)
                // 减弱动态时不做位移动画，仍保留短暂完成确认态。
                delay(160L)
            } else {
                offset.animateTo(
                    targetValue = maxTravelPx,
                    animationSpec = GlassMotion.state(),
                )
                // 满格停一拍，让勾和满条填充被看清，再交给外层的淡出退场。
                delay(300L)
            }
            onConfirmed()
        }
    }

    // 提示箭头只在正常模式来回轻推；减弱动态时停在中间亮度，不持续运动。
    val nudge = if (reducedMotion) {
        0.5f
    } else {
        val hint = rememberInfiniteTransition(label = "swipeHintNudge")
        hint.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 760, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "swipeHintNudgeValue",
        ).value
    }
    val returnSpec = if (reducedMotion) androidx.compose.animation.core.snap<Float>()
        else tween(GlassMotion.FADE_MS, easing = GlassMotion.EASE_OUT)

    // 拖动起点在轨道任意位置都行；位移从按下点开始累计，不必正好捏住圆钮。
    Box(
        Modifier
            .fillMaxWidth()
            .height(trackH)
            .onSizeChanged { widthPx = it.width }
            .clip(CircleShape)
            .background(railColor)
            .border(1.dp, railEdge, CircleShape)
            .semantics {
                role = Role.Button
                contentDescription = "滑动确认已阅读并同意免责声明，进入主界面"
                onClick(label = "确认并同意") {
                    confirm()
                    true
                }
            }
            .pointerInput(maxTravelPx, confirmed) {
                if (confirmed || maxTravelPx <= 0f) return@pointerInput
                detectHorizontalDragGestures(
                    onDragStart = { },
                    onDragCancel = {
                        if (!confirmed) {
                            scope.launch {
                                offset.animateTo(
                                    targetValue = 0f,
                                    animationSpec = returnSpec,
                                )
                            }
                        }
                    },
                    onDragEnd = {
                        if (!confirmed) {
                            if (offset.value >= maxTravelPx * 0.88f) {
                                confirm()
                            } else {
                                scope.launch {
                                    offset.animateTo(
                                        targetValue = 0f,
                                animationSpec = returnSpec,
                                    )
                                }
                            }
                        }
                    },
                    onHorizontalDrag = { change, dragAmount ->
                        if (!confirmed) {
                            change.consume()
                            val next = (offset.value + dragAmount).coerceIn(0f, maxTravelPx)
                            scope.launch { offset.snapTo(next) }
                        }
                    },
                )
            },
        contentAlignment = Alignment.CenterStart,
    ) {
        // 填充条：静止时是托在圆钮下的一小段强调色胶囊，随拖动一直延伸到整条轨道。
        Spacer(
            Modifier
                .matchParentSize()
                .drawBehind {
                    val fillWidth = (trackPx + offset.value).coerceAtMost(size.width)
                    drawRoundRect(
                        brush = Brush.horizontalGradient(
                            colors = listOf(
                                railAccent.copy(alpha = 0.46f),
                                railAccent.copy(alpha = 0.82f),
                                railAccent,
                            ),
                            startX = 0f,
                            endX = size.width,
                        ),
                        topLeft = Offset.Zero,
                        size = Size(fillWidth, size.height),
                        cornerRadius = CornerRadius(size.height / 2f, size.height / 2f),
                    )
                },
        )

        // 提示文字：开始滑动后很快淡出，把位置让给推进的圆钮。
        Row(
            Modifier
                .matchParentSize()
                .graphicsLayer {
                    val progress = if (maxTravelPx > 0f) offset.value / maxTravelPx else 0f
                    alpha = (1f - progress * 7f).coerceIn(0f, 1f)
                }
                .padding(start = 65.dp, end = 8.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                "滑动确认进入主界面",
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 0.1.sp,
                color = railHint,
                maxLines = 1,
                softWrap = false,
            )
            Spacer(Modifier.width(5.dp))
            Text(
                "›››",
                modifier = Modifier.graphicsLayer {
                    translationX = nudge * 4.dp.toPx()
                    alpha = 0.50f + 0.42f * nudge
                },
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp,
                color = railAccent,
                maxLines = 1,
                softWrap = false,
            )
        }

        // 白色圆钮：只做 layout 阶段的位移动画，拖动时不触发整张卡重组。
        Box(
            Modifier
                .offset { IntOffset((padPx + offset.value).roundToInt(), 0) }
                .size(knobD)
                .shadow(5.dp, CircleShape, clip = false)
                .clip(CircleShape)
                .background(
                    Brush.verticalGradient(
                        listOf(Color.White, if (night) Color(0xFFE8F3F1) else Color(0xFFF0F6F5)),
                    ),
                )
                .border(1.dp, Color.White.copy(alpha = 0.70f), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            SliderGlyph(confirmed = confirmed, tint = if (night) Color(0xFF132338) else Color(0xFF122033))
        }
    }
}

@Composable
private fun SliderGlyph(confirmed: Boolean, tint: Color) {
    val reducedMotion = LocalGlassReducedMotion.current
    val morph by animateFloatAsState(
        targetValue = if (confirmed) 1f else 0f,
        animationSpec = if (reducedMotion) androidx.compose.animation.core.snap()
            else GlassMotion.state(),
        label = "sliderGlyphMorph",
    )
    Canvas(Modifier.size(22.dp)) {
        val s = size.width / 24f
        val stroke = 2.5.dp.toPx()
        // 右箭头淡出。
        val arrowAlpha = (1f - morph * 1.6f).coerceIn(0f, 1f)
        if (arrowAlpha > 0.01f) {
            val arrow = Path().apply {
                moveTo(4f * s, 12f * s)
                lineTo(19.5f * s, 12f * s)
                moveTo(14.5f * s, 7f * s)
                lineTo(19.5f * s, 12f * s)
                lineTo(14.5f * s, 17f * s)
            }
            drawPath(
                arrow,
                tint.copy(alpha = arrowAlpha),
                style = Stroke(width = stroke, cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
        }
        // 对勾带一点回弹放大；morph 的 spring 允许过冲到 1 以上，alpha 单独夹紧。
        val checkAlpha = ((morph - 0.15f) / 0.55f).coerceIn(0f, 1f)
        if (checkAlpha > 0.01f) {
            val pulse = (0.72f + 0.28f * morph).coerceIn(0.72f, 1.12f)
            val check = Path().apply {
                val cx = 12f * s
                val cy = 12f * s
                fun p(x: Float, y: Float) = Pair(cx + (x - 12f) * s * pulse, cy + (y - 12f) * s * pulse)
                val a = p(5f, 12.5f)
                val b = p(10f, 17.5f)
                val c = p(19f, 7.5f)
                moveTo(a.first, a.second)
                lineTo(b.first, b.second)
                lineTo(c.first, c.second)
            }
            drawPath(
                check,
                tint.copy(alpha = checkAlpha),
                style = Stroke(
                    width = stroke,
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round,
                ),
            )
        }
    }
}
