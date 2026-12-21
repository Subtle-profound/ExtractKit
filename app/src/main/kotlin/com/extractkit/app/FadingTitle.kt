package com.extractkit.app

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.zIndex
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.systemBars
import top.yukonga.miuix.kmp.blur.ProgressiveBlur
import top.yukonga.miuix.kmp.blur.layerBackdrop
import top.yukonga.miuix.kmp.blur.progressiveTextureBlur

/**
 * KernelSU (tiann/KernelSU) 同源的渐进毛玻璃顶栏带：
 * 由整页 backdrop 提供背景内容，ProgressiveBlur.Top 让模糊强度从顶部 1 连续衰减到底部 0，
 * scrim 从 0.94 淡到透明，确保看不到后面滚动的字；带子从状态栏顶部开始，全宽无空隙。
 * 标题自身在前景层绘制，永不模糊；滚动内容从顶栏下沿物理截断。
 */
@Composable
internal fun HeaderFrostBand(
    backdrop: top.yukonga.miuix.kmp.blur.LayerBackdrop,
    maskColor: Color,
    height: Dp,
    active: Boolean,
    curve: Float = 0.6f,
) {
    if (!active) return
    val density = LocalDensity.current
    val scrim = Brush.verticalGradient(
        0f to maskColor.copy(alpha = 1f),
        0.25f to maskColor.copy(alpha = 1f),
        0.5f to maskColor.copy(alpha = 0.98f),
        0.75f to maskColor.copy(alpha = 0.90f),
        0.9f to maskColor.copy(alpha = 0.72f),
        1f to Color.Transparent,
    )
    Box(
        Modifier.fillMaxWidth().height(height + with(density) { WindowInsets.systemBars.getTop(density).toDp() })
            .progressiveTextureBlur(
                backdrop = backdrop,
                shape = RectangleShape,
                blurRadius = 32f,
                gradient = ProgressiveBlur.Top.copy(startFraction = 0f, endFraction = 1f, curve = curve),
                enabled = true,
            )
            .drawWithContent {
                drawContent()
                drawRect(brush = scrim, size = Size(size.width, size.height))
            },
    )
}

/** 固定顶栏：渐变毛玻璃带 + 清晰标题前景，内容为 null 时只画玻璃带。 */
@Composable
internal fun FixedHeader(
    backdrop: top.yukonga.miuix.kmp.blur.LayerBackdrop,
    maskColor: Color,
    height: Dp,
    active: Boolean = true,
    title: @Composable BoxScope.() -> Unit,
) {
    Box(Modifier.fillMaxWidth().layerBackdrop(backdrop)) {
        HeaderFrostBand(backdrop, maskColor, height, active)
        Column(Modifier.fillMaxWidth().windowInsetsPadding(WindowInsets.statusBars)) {
            Box(Modifier.fillMaxWidth().height(height), content = title)
        }
    }
}

/** 固定顶栏前景容器：标题 + 操作按钮（含主题开关）始终清晰。 */
@Composable
internal fun FadingTitle(
    scroll: ScrollState,
    maskColor: Color,
    height: Dp = 72.dp,
    content: @Composable BoxScope.() -> Unit,
) {
    Box(Modifier.fillMaxWidth().zIndex(5f), content = content)
}