package com.extractkit.app

import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.GraphicsLayerScope
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp

/**
 * 9.650：给玻璃的实时动画图层留出投影空间。
 *
 * graphicsLayer 会先按图层边界生成离屏纹理，drawBackdrop 画到边界外的阴影会被硬切。
 * 这里把图层和它测量的内容一起向外扩 [margin]（每边），再把布局报告缩回原尺寸、
 * 反向放置内容。视觉位置、手势命中范围、对齐和缩放中心都不变，只有离屏纹理变大。
 * 只在动画期间调用；静止态仍应撤掉图层，恢复实时玻璃。
 */
internal fun Modifier.shadowSafeLayer(
    margin: Dp,
    layer: GraphicsLayerScope.() -> Unit,
): Modifier = this
    .layout { measurable, constraints ->
        val marginPx = margin.roundToPx()
        val extra = marginPx * 2
        fun grown(value: Int): Int =
            if (value == Constraints.Infinity) Constraints.Infinity
            else (value.toLong() + extra).coerceAtMost((Constraints.Infinity - 1).toLong()).toInt()
        val placeable = measurable.measure(
            Constraints(
                minWidth = grown(constraints.minWidth),
                maxWidth = grown(constraints.maxWidth),
                minHeight = grown(constraints.minHeight),
                maxHeight = grown(constraints.maxHeight),
            )
        )
        layout(
            width = (placeable.width - extra).coerceAtLeast(0),
            height = (placeable.height - extra).coerceAtLeast(0),
        ) {
            // 内容向左上移出 margin，被扩大的图层底边仍与原布局底边对齐。
            placeable.place(-marginPx, -marginPx)
        }
    }
    .graphicsLayer(layer)
    .padding(margin)
