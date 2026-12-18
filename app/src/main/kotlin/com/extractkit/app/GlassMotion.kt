package com.extractkit.app

import android.animation.ValueAnimator
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext

/**
 * 9.647：全应用共用的「响应 / 过渡 / 层次」动效 token。
 * 交互反馈用短促按下 + 有阻尼的弹簧回弹；内容移动用缓动而不是生硬加速；
 * 大面板比小状态享有更长的阅读时间。退出不再使用 ease-in，而是更短的同向 ease-out。
 */
internal object GlassMotion {
    // 反馈层：按下明确、松开由弹簧接手，不回弹到夸张。
    const val PRESS_DOWN_MS = 140
    const val PRESS_SCALE = 0.978f
    const val PRESS_ALPHA = 0.93f

    // 内容层：进入从容、退出利落但仍可看清去向。
    const val ENTER_MS = 320
    const val EXIT_MS = 240
    const val STATE_MS = 300
    const val FADE_MS = 240
    const val TAB_MS = 400
    // 找包胶囊 → 结果卡：同一个表面宽高延展 620ms，圆角逐帧收敛 500ms。
    // 形变只向落位前进，不越过目标再回收：结果卡落定后不能缩一下再迎出下载按钮。
    const val SHAPE_MORPH_MS = 620
    const val SHAPE_RADIUS_MS = 500
    // 「粘滞胶囊」：前缘先走，尾缘晚 80ms 以带回弹的曲线跟上，形成短暂拉伸。
    const val TAB_LEAD_MS = 280
    const val TAB_TRAIL_MS = 500
    const val TAB_TRAIL_DELAY_MS = 80

    // 层次层：沿用原来的定时缓动面板；不保留弹簧参数或动画分支。
    // 退场滑走 280ms，内容淡出 240ms；遮罩使用同一退场时长，从关闭首帧线性淡出。
    const val SHEET_ENTER_MS = 420
    const val SHEET_EXIT_MS = 280
    const val SHEET_FADE_IN_MS = 300
    const val SHEET_FADE_OUT_MS = 240
    const val SCRIM_ENTER_MS = 320
    const val SCRIM_EXIT_MS = SHEET_EXIT_MS
    const val TOAST_ENTER_MS = 240
    const val TOAST_EXIT_MS = 200

    // 首页编队：每张卡错开一小段，用弹簧上浮而不是同步缩放/闪现。
    const val CARD_STAGGER_MS = 56
    const val CARD_TRAVEL_DP = 16
    const val COLLIDE_DELAY_MS = 210
    const val COLLIDE_TRAVEL_DP = 118
    const val COLLIDE_FADE_MS = 180

    /** 强 ease-out：只用于视觉上「已经决定要进来」的淡入/位移收尾。 */
    val EASE_OUT = CubicBezierEasing(0.23f, 1f, 0.32f, 1f)
    /** 屏幕上已有元素的移动/形变：两端平滑，避免中途顿挫。 */
    val EASE_MOVE = CubicBezierEasing(0.77f, 0f, 0.175f, 1f)
    /** 底部 Sheet 抬起与下载胶囊共用的抽屉曲线。 */
    val EASE_DRAWER = CubicBezierEasing(0.32f, 0.72f, 0f, 1f)
    /** 颜色/明暗等状态变化：标准 ease-in-out，不制造速度尖峰。 */
    val EASE_STATE = CubicBezierEasing(0.4f, 0f, 0.2f, 1f)
    /** Gooey 胶囊前缘：cubic-bezier(.5,0,.2,1)，快速但两端平滑。 */
    val EASE_TAB_LEAD = CubicBezierEasing(0.5f, 0f, 0.2f, 1f)
    /** Gooey 胶囊尾缘：cubic-bezier(.34,1.56,.64,1)，轻微越过落位再收回。 */
    val EASE_TAB_TRAIL = CubicBezierEasing(0.34f, 1.56f, 0.64f, 1f)
    /** Shape Morph：宽高走强 ease-out，速度单调衰减到零，不越过终态回弹；圆角单独走 EASE_OUT。 */
    val EASE_SHAPE = CubicBezierEasing(0.22f, 1f, 0.36f, 1f)

    fun enter(): FiniteAnimationSpec<Float> = tween(ENTER_MS, easing = EASE_OUT)
    fun exit(): FiniteAnimationSpec<Float> = tween(EXIT_MS, easing = EASE_OUT)
    fun state(): FiniteAnimationSpec<Float> = tween(STATE_MS, easing = EASE_STATE)
    /** 同一表面从 168×50 胶囊向下长成整宽结果卡；只插值几何，不交叉淡化表面。 */
    fun shapeMorph(): FiniteAnimationSpec<Float> = tween(SHAPE_MORPH_MS, easing = EASE_SHAPE)
    fun shapeRadius(): FiniteAnimationSpec<Float> = tween(SHAPE_RADIUS_MS, easing = EASE_OUT)
    fun fade(): FiniteAnimationSpec<Float> = tween(FADE_MS, easing = EASE_OUT)
    fun pressDown(): FiniteAnimationSpec<Float> = tween(PRESS_DOWN_MS, easing = EASE_OUT)
    /** 阻尼 0.78：松手后有且仅有一次轻微余震，接近实体按键的触感。 */
    fun pressUp(): FiniteAnimationSpec<Float> = spring(dampingRatio = 0.78f, stiffness = 380f)
    /** 胶囊前缘（先到的边）：280ms 领先。 */
    fun <T> tabLead(): androidx.compose.animation.core.TweenSpec<T> = tween(TAB_LEAD_MS, easing = EASE_TAB_LEAD)
    /** 胶囊尾缘（后跟的边）：延迟 80ms，再以 500ms 回弹追上。 */
    fun <T> tabTrail(): androidx.compose.animation.core.TweenSpec<T> =
        tween(TAB_TRAIL_MS, delayMillis = TAB_TRAIL_DELAY_MS, easing = EASE_TAB_TRAIL)
    /** 卡片上浮的落位：无回弹、长时间收敛，避免几张大卡同时「弹」。 */
    fun cardLift(): FiniteAnimationSpec<Float> = spring(dampingRatio = 0.86f, stiffness = 280f)
    /** 底部两颗按钮相向撞入：刻意欠阻尼，让它们在中心相碰后越过原位、再弹回站稳。 */
    fun buttonLift(): FiniteAnimationSpec<Float> = spring(dampingRatio = 0.52f, stiffness = 620f, visibilityThreshold = 0.4f)
    /** 碰撞时按钮要先被看见，再发生位移；180ms 淡入比通用内容进场更快。 */
    fun collideFade(): FiniteAnimationSpec<Float> = tween(COLLIDE_FADE_MS, easing = EASE_OUT)
    /** toast 的缩放入场：轻弹簧把注意力软软托起来。 */
    fun toastIn(): FiniteAnimationSpec<Float> = spring(dampingRatio = 0.76f, stiffness = 340f)
    fun toastOut(): FiniteAnimationSpec<Float> = tween(TOAST_EXIT_MS, easing = EASE_OUT)

    // 9.671：首页两颗钮互换形态（圆形闪电 ↔ 日志胶囊）。与结果卡形变相反，这里允许越过落位一点：
    // 两个对等控件交换形状，「弹过去」才读得出换过来了；damping 0.58 ≈ 越过 11%，约 600ms 站稳。
    const val SWAP_DAMPING = 0.58f
    const val SWAP_STIFFNESS = 380f
    /** 未就绪时点圆钮：快、短、不余震 —— 拒绝的手感，不是撞一下再晃。 */
    const val SHAKE_MS = 460
    const val SHAKE_SWINGS = 5f
    const val SHAKE_DEGREES = 9f

    /** 圆形 ↔ 长胶囊的宽度插值：欠阻尼弹簧，对齐 DawnUI Shape Morph 的 cubic-bezier(.34,1.56,.64,1)。 */
    fun <T> swap(): FiniteAnimationSpec<T> = spring(dampingRatio = SWAP_DAMPING, stiffness = SWAP_STIFFNESS)

    /** 抖动旋转角：phase 0→1 走 5 个半周期，振幅线性衰减到 0，首尾都停在中立位。 */
    fun shakeDegrees(phase: Float): Float {
        val p = phase.coerceIn(0f, 1f)
        return SHAKE_DEGREES * kotlin.math.sin(p * kotlin.math.PI.toFloat() * SHAKE_SWINGS) * (1f - p)
    }
}

/** Root 处只订阅一次系统“移除动画/动画时长缩放”，由所有组件共享。 */
internal val LocalGlassReducedMotion = compositionLocalOf { false }

@Composable
internal fun rememberReducedMotion(): Boolean {
    val context = LocalContext.current
    var reduced by remember { mutableStateOf(!ValueAnimator.areAnimatorsEnabled()) }
    DisposableEffect(context) {
        val resolver = context.applicationContext.contentResolver
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reduced = !ValueAnimator.areAnimatorsEnabled()
            }
        }
        runCatching {
            resolver.registerContentObserver(
                Settings.Global.getUriFor("animator_duration_scale"), false, observer,
            )
        }
        onDispose { runCatching { resolver.unregisterContentObserver(observer) } }
    }
    return reduced
}
