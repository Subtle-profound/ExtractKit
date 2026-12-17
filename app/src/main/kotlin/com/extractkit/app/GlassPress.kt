package com.extractkit.app

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/**
 * 玻璃上的点击：不要系统 ripple，只做轻微的「按下去」反馈——整体变淡 + 缩一点点。
 * 9.645：按下 100ms / 回弹 180ms 的强 ease-out，只动 transform 与 alpha；
 * 系统开启“移除动画”时只保留透明度反馈，不缩放。
 */
// 注意 onClick 放最后：便于 `.glassClickable { ... }` 尾随 lambda 始终绑定到点击。
@Composable
internal fun Modifier.glassClickable(
    onLongClick: (() -> Unit)? = null,
    enabled: Boolean = true,
    onClick: () -> Unit,
): Modifier {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val reduce = LocalGlassReducedMotion.current
    val pressState = animateFloatAsState(
        targetValue = if (pressed && enabled) 1f else 0f,
        animationSpec = if (pressed) GlassMotion.pressDown() else GlassMotion.pressUp(),
        label = "glassPress",
    )
    // 空闲/禁用时不能保留图层：graphicsLayer 的 bounds 会裁掉后面 drawBackdrop 画的投影。
    // derived 布尔值只在开始按下、回弹归零时各重组一次；动画帧仍只更新 draw。
    val pressLayer by remember { derivedStateOf { pressState.value > 0f } }
    val gesture = if (onLongClick != null) {
        Modifier.combinedClickable(
            enabled = enabled,
            interactionSource = source,
            indication = null,
            onClick = onClick,
            onLongClick = onLongClick,
        )
    } else {
        Modifier.clickable(
            enabled = enabled,
            interactionSource = source,
            indication = null,
            onClick = onClick,
        )
    }
    return this
        .then(gesture)
        .then(if (pressLayer) Modifier.shadowSafeLayer(margin = 48.dp) {
            // 禁用只关闭手势，不改变玻璃及其内容的透明度。
            // 结果卡匹配后整块 surface 都处于 enabled=false，旧实现这里乘 0.55，
            // 会把标题 #111114 洗成灰色，也会让运行中/已完成的下载胶囊无故变淡。
            val press = pressState.value
            alpha = if (enabled) 1f - (1f - GlassMotion.PRESS_ALPHA) * press else 1f
            val s = if (reduce) 1f else 1f - (1f - GlassMotion.PRESS_SCALE) * press
            scaleX = s
            scaleY = s
        } else Modifier)
}
