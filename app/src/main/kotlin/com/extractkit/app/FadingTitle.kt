package com.extractkit.app

import android.content.Context
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * 需求1：页面标题随下滑「从标题下方截断 + 模糊」。
 *
 * 遮罩是一层盖在标题上的背景色渐变：顶端的遮蔽强度 = fade（随滚动 0→1），
 * 到底部标题截断处衰减到 fade * 0.2。按用户的定义，遮蔽强度 1 = 完全不可见、
 * 0 = 完全可见，所以顶部越滚越不可见、底部始终保留 20% 的余量，标题看上去
 * 渐渐沉入背景、同时下方内容从标题下沿被截断。
 *
 * @param scroll 该页外层 verticalScroll 的 ScrollState（必须是同一个实例）。
 * @param maskColor 遮盖色，取页面背景色（pal.card），白天隐入白、夜间隐入深色。
 * @param height 标题区高度，渐变覆盖的高度范围。
 */
@Composable
internal fun FadingTitle(
    scroll: ScrollState,
    maskColor: Color,
    height: Dp = 72.dp,
    content: @Composable () -> Unit,
) {
    val reduce = LocalGlassReducedMotion.current
    val heightPx = with(LocalDensity.current) { height.toPx() }
    // 滚动多少就淡出多少，滚过一整个标题高度后达到满强度；减弱动态时不遮蔽。
    val fade = if (reduce) 0f else (scroll.value / heightPx.coerceAtLeast(1f)).coerceIn(0f, 1f)
    Box(Modifier.fillMaxWidth()) {
        content()
        if (fade > 0.001f) {
            Canvas(Modifier.matchParentSize()) {
                drawRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(
                            maskColor.copy(alpha = 1f * fade),
                            maskColor.copy(alpha = 0.2f * fade),
                        ),
                        startY = 0f,
                        endY = size.height,
                    ),
                    size = Size(size.width, size.height),
                )
            }
        }
    }
}