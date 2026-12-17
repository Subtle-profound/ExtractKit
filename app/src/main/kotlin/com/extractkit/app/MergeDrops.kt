package com.extractkit.app

import android.graphics.BlurMaskFilter
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.Paint
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.min
import androidx.compose.animation.core.withInfiniteAnimationFrameNanos

/** 与已确认网页预览完全一致的纯数学，供绘制与单测共用。坐标为 120 x 110 的 viewBox。 */
internal data class DropFrame(val ax: Float, val ay: Float, val bx: Float, val by: Float)

internal object MergeDropsMath {
    const val VIEW_W = 120f
    const val VIEW_H = 110f
    const val BIG_R = 20f
    const val SMALL_R = 13f
    /** SVG feGaussianBlur stdDeviation=5 -> Android 物理模糊半径换算（约 1.56 倍）。 */
    const val BLUR_MASK_RADIUS = 7.8f
    const val GOO_GAIN = 22f
    const val GOO_INTERCEPT = 9f
    const val STILL_PULSE_MS = 2400f

    /** 原始 DawnUI Merge Drops 公式；t 为秒。 */
    fun moving(t: Float): DropFrame {
        val angle = t * 1.3f
        val distance = 24f + 10f * sin(t * 2.1f)
        val ax = 60f - cos(angle) * distance * 0.3f
        val ay = 55f - sin(angle) * distance * 0.3f
        val bx = 60f + cos(angle) * distance * 0.85f
        val by = 55f + sin(angle) * distance * 0.85f
        return DropFrame(ax, ay, bx, by)
    }

    /** 减弱动态：合并成一团、不移动；透明度另由 2.4s 的温和脉冲驱动。 */
    fun still() = DropFrame(54f, 55f, 66f, 55f)

    fun stillPulse(seconds: Float): Float =
        0.81f + 0.19f * cos(seconds * (2f * PI.toFloat() / (STILL_PULSE_MS / 1000f)))

    /** 水滴只跟主题明暗走：夜间纯白、日间纯黑，不混入主题的暖金/灰蓝墨色。 */
    fun inkFor(darkTheme: Boolean): Triple<Float, Float, Float> =
        if (darkTheme) Triple(1f, 1f, 1f) else Triple(0f, 0f, 0f)

    /**
     * 复刻 goo filter 的 alpha 阈值：feColorMatrix alpha 列 22、bias -9。
     * 模糊白圆在透明底上预乘后 R=G=B=A，因此把阈值后的 alpha 作为 r/g/b 的系数，
     * 再乘目标 ink 的 sRGB 分量，得到纯色墨迹且保留 smoothstep 边缘。
     */
    fun matrixFor(red: Float, green: Float, blue: Float): FloatArray {
        val r = red.coerceIn(0f, 1f)
        val g = green.coerceIn(0f, 1f)
        val b = blue.coerceIn(0f, 1f)
        val bias = -GOO_INTERCEPT * 255f
        return floatArrayOf(
            0f, 0f, 0f, r * GOO_GAIN, r * bias,
            0f, 0f, 0f, g * GOO_GAIN, g * bias,
            0f, 0f, 0f, b * GOO_GAIN, b * bias,
            0f, 0f, 0f, GOO_GAIN, bias,
        )
    }
}

/**
 * 执行中状态栏水滴：正常模式与审批过的网页公式一致；减弱动态下改为静态合并 + 温和透明脉冲。
 * 使用离屏 layer 的 ColorMatrix 在 GPU 端完成阈值融合，只叠两张模糊圆，不读像素。
 */
@Composable
internal fun MergeDrops(
    darkTheme: Boolean,
    reducedMotion: Boolean,
    modifier: Modifier = Modifier,
) {
    var clock by remember { mutableFloatStateOf(0f) }
    var pulse by remember { mutableFloatStateOf(1f) }
    LaunchedEffect(reducedMotion) {
        if (reducedMotion) {
            val start = withInfiniteAnimationFrameNanos { it }
            while (true) {
                withInfiniteAnimationFrameNanos { now ->
                    pulse = MergeDropsMath.stillPulse((now - start) / 1_000_000_000f)
                }
            }
        } else {
            val start = withInfiniteAnimationFrameNanos { it }
            while (true) {
                withInfiniteAnimationFrameNanos { now ->
                    clock = (now - start) / 1_000_000_000f
                }
            }
        }
    }

    val (red, green, blue) = MergeDropsMath.inkFor(darkTheme)
    val white = android.graphics.Color.WHITE
    val blurFilter = remember { BlurMaskFilter(MergeDropsMath.BLUR_MASK_RADIUS, BlurMaskFilter.Blur.NORMAL) }
    val circlePaint = remember { Paint(Paint.ANTI_ALIAS_FLAG).also { it.color = white; it.maskFilter = blurFilter } }
    val layerPaint = remember(darkTheme) {
        Paint().apply {
            colorFilter = ColorMatrixColorFilter(
                ColorMatrix(MergeDropsMath.matrixFor(red, green, blue)),
            )
        }
    }

    Canvas(modifier) {
        val scale = min(size.width / MergeDropsMath.VIEW_W, size.height / MergeDropsMath.VIEW_H)
        if (scale <= 0f) return@Canvas
        val left = (size.width - MergeDropsMath.VIEW_W * scale) / 2f
        val top = (size.height - MergeDropsMath.VIEW_H * scale) / 2f
        val frame = if (reducedMotion) MergeDropsMath.still() else MergeDropsMath.moving(clock)
        layerPaint.alpha = ((if (reducedMotion) pulse else 1f).coerceIn(0f, 1f) * 255f).toInt()
        drawIntoCanvas { canvas ->
            val native = canvas.nativeCanvas
            val outer = native.save()
            native.translate(left, top)
            native.scale(scale, scale)
            val layer = native.saveLayer(
                0f, 0f, MergeDropsMath.VIEW_W, MergeDropsMath.VIEW_H, layerPaint,
            )
            native.drawCircle(frame.ax, frame.ay, MergeDropsMath.BIG_R, circlePaint)
            native.drawCircle(frame.bx, frame.by, MergeDropsMath.SMALL_R, circlePaint)
            native.restoreToCount(layer)
            native.restoreToCount(outer)
        }
    }
}
