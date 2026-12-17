package com.extractkit.app

import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.BlurredEdgeTreatment
import androidx.compose.ui.draw.blur
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** 致谢页最后一行。不是按钮、不加卡片，直接落在页面底色上。 */
internal const val THANKS_TO_USERS = "以及每位提供日志和意见的使用者"

/**
 * 9.650：字体边缘呼吸发光，取自定稿网页的暖白字芯 + 三层柔光。
 * 夜晚从暖灰字芯向暖白呼吸，光晕向外铺开；白天改用暖棕字芯与琥珀光，
 * 让同一束光大在白底上也能读出来。字芯与光晕同相位，2.2s 扩散、2.2s 回收。
 * 减弱动态时停在柔和亮态，静态文字没有闪烁。三层光只负责绘制，语义树只保留字芯一次。
 */
@Composable
internal fun ThanksGlowSignature() {
    val reduceMotion = LocalGlassReducedMotion.current
    val breath: State<Float> = if (reduceMotion) {
        remember { mutableFloatStateOf(0.68f) }
    } else {
        val transition = rememberInfiniteTransition(label = "thanksBreath")
        transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(2200, easing = CubicBezierEasing(0.42f, 0f, 0.58f, 1f)),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "thanksBreathPhase",
        )
    }
    val mix = EkTheme.mixCoarse.coerceIn(0f, 1f)
    val low = lerp(Color(0xFF80766B), Color(0xFF99958E), mix)
    val high = lerp(Color(0xFF44362A), Color(0xFFF8F5EE), mix)
    val halo = lerp(Color(0xFFD99455), Color(0xFFFFEDD4), mix)
    val near = 0.20f + (0.62f - 0.20f) * mix
    val middle = 0.13f + (0.42f - 0.13f) * mix
    val far = 0.08f + (0.28f - 0.08f) * mix
    val core = lerp(low, high, breath.value)

    Box(
        Modifier.fillMaxWidth().padding(horizontal = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        // 先远后近，最后画清晰字芯；模糊半径逐层缩小，字芯始终保持锐利。
        GlowInkTier(THANKS_TO_USERS, halo, 9.dp, far, breath)
        GlowInkTier(THANKS_TO_USERS, halo, 4.dp, middle, breath)
        GlowInkTier(THANKS_TO_USERS, halo, 1.5.dp, near, breath)
        Text(
            text = THANKS_TO_USERS,
            color = core,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            letterSpacing = 1.sp,
            lineHeight = 22.sp,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun GlowInkTier(
    text: String,
    color: Color,
    radius: Dp,
    strength: Float,
    breath: State<Float>,
) {
    Text(
        text = text,
        color = color,
        modifier = Modifier
            .clearAndSetSemantics { }
            // alpha 层放在模糊内侧；若在外侧，它自己的紧凑边界会先裁掉扩散出去的光。
            .graphicsLayer { alpha = strength * breath.value }
            .blur(radius, BlurredEdgeTreatment.Unbounded),
        fontSize = 14.sp,
        fontWeight = FontWeight.Medium,
        letterSpacing = 1.sp,
        lineHeight = 22.sp,
        textAlign = TextAlign.Center,
    )
}
