package com.extractkit.app

import java.io.File
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 9.647/9.648：水滴公式与纯黑白墨迹、分层舒适动效 token、Gooey 胶囊与阴影同步接线。 */
class GlassMotionContractTest {
    private fun near(expected: Float, actual: Float, eps: Float = 0.02f) =
        assertTrue("expected $expected but was $actual", abs(expected - actual) <= eps)

    private fun source(relative: String): String {
        val roots = listOf(".", "..", "app", "extract-kit", "extract-kit/app")
        val found = roots.map { File(it, relative) }.firstOrNull { it.isFile }
        assertTrue("missing source $relative", found != null)
        return found!!.readText()
    }
    private fun compact(s: String) = s.filterNot { it.isWhitespace() }
    private fun count(hay: String, needle: String): Int {
        var n = 0
        var at = hay.indexOf(needle)
        while (at >= 0) { n++; at = hay.indexOf(needle, at + needle.length) }
        return n
    }

    @Test fun movingDropsMatchApprovedDawnUiFormula() {
        // t=0: angle=0, distance=24, r20 at center-7.2, r13 at center+20.4.
        val a = MergeDropsMath.moving(0f)
        near(52.8f, a.ax); near(55f, a.ay); near(80.4f, a.bx); near(55f, a.by)
        for (t in listOf(0.37f, 1.25f, 3.81f, 9.4f)) {
            val angle = t * 1.3f
            val d = 24f + 10f * sin(t * 2.1f)
            val f = MergeDropsMath.moving(t)
            near(60f - cos(angle) * d * 0.3f, f.ax)
            near(55f - sin(angle) * d * 0.3f, f.ay)
            near(60f + cos(angle) * d * 0.85f, f.bx)
            near(55f + sin(angle) * d * 0.85f, f.by)
            assertTrue(d in 14f..34f)
        }
        assertEquals(120f, MergeDropsMath.VIEW_W); assertEquals(110f, MergeDropsMath.VIEW_H)
        assertEquals(20f, MergeDropsMath.BIG_R); assertEquals(13f, MergeDropsMath.SMALL_R)
    }

    @Test fun reducedMotionStillMergesAndPulsesGently() {
        val s = MergeDropsMath.still()
        near(54f, s.ax); near(55f, s.ay); near(66f, s.bx); near(55f, s.by)
        // Two radii overlap at rest; never driven by clock while reduced.
        assertTrue(abs(s.bx - s.ax) < MergeDropsMath.BIG_R + MergeDropsMath.SMALL_R)
        near(1f, MergeDropsMath.stillPulse(0f), 0.001f)
        near(0.62f, MergeDropsMath.stillPulse(1.2f), 0.002f)
        near(1f, MergeDropsMath.stillPulse(2.4f), 0.001f)
        near(0.81f, MergeDropsMath.stillPulse(0.6f), 0.002f)
        near(0.81f, MergeDropsMath.stillPulse(1.8f), 0.002f)
    }

    @Test fun gooColorMatrixAppliesGainAndInterceptToInk() {
        val m = MergeDropsMath.matrixFor(0.25f, 0.5f, 1f)
        assertEquals(20, m.size)
        for (c in 0..2) {
            val ink = floatArrayOf(0.25f, 0.5f, 1f)[c]
            assertEquals(0f, m[c * 5 + 0], 0f); assertEquals(0f, m[c * 5 + 1], 0f)
            assertEquals(0f, m[c * 5 + 2], 0f)
            near(ink * 22f, m[c * 5 + 3], 0.0001f)
            near(-ink * 9f * 255f, m[c * 5 + 4], 0.05f)
        }
        assertEquals(0f, m[15], 0f); assertEquals(22f, m[18], 0f); assertEquals(-2295f, m[19], 0f)
        // Out-of-range ink cannot make the filter amplify past full scale.
        val clamped = MergeDropsMath.matrixFor(-1f, 2f, 0.5f)
        assertEquals(0f, clamped[3], 0f); assertEquals(22f, clamped[8], 0f)
    }

    @Test fun dropsUsePureWhiteInDarkModeAndPureBlackInLightMode() {
        val dark = MergeDropsMath.inkFor(true)
        val light = MergeDropsMath.inkFor(false)
        assertEquals(Triple(1f, 1f, 1f), dark)
        assertEquals(Triple(0f, 0f, 0f), light)
        val white = MergeDropsMath.matrixFor(dark.first, dark.second, dark.third)
        for (c in 0..2) {
            assertEquals(22f, white[c * 5 + 3], 0f)
            assertEquals(-2295f, white[c * 5 + 4], 0.05f)
        }
        val black = MergeDropsMath.matrixFor(light.first, light.second, light.third)
        for (c in 0..2) { assertEquals(0f, black[c * 5 + 3], 0f); assertEquals(0f, black[c * 5 + 4], 0f) }
        assertEquals(22f, black[18], 0f)
        val drops = source("src/main/kotlin/com/extractkit/app/MergeDrops.kt")
        assertTrue(drops.contains("internal fun MergeDrops(\n    darkTheme: Boolean,"))
        assertFalse("drops must not consume theme ink colors", drops.contains("color.toArgb"))
        assertTrue(drops.contains("MergeDropsMath.matrixFor(red, green, blue)"))
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        assertTrue(main.contains("darkTheme = EkTheme.dark,"))
    }

    @Test fun motionTokensUseComfortableLayeredTimingAndSprings() {
        // 反馈层按下要快而明确，松开交给弹簧；内容层不再一刀切压到 100–280ms。
        assertTrue(GlassMotion.PRESS_DOWN_MS in 120..160)
        assertTrue(GlassMotion.ENTER_MS in 300..360)
        assertTrue(GlassMotion.EXIT_MS in 220..280)
        assertTrue(GlassMotion.STATE_MS in 280..340)
        assertTrue(GlassMotion.SHEET_ENTER_MS in 380..480)
        assertEquals(280, GlassMotion.SHEET_EXIT_MS)
        assertEquals(300, GlassMotion.SHEET_FADE_IN_MS)
        assertEquals(240, GlassMotion.SHEET_FADE_OUT_MS)
        assertEquals(GlassMotion.SHEET_EXIT_MS, GlassMotion.SCRIM_EXIT_MS)
        assertEquals(320, GlassMotion.SCRIM_ENTER_MS)
        assertTrue(GlassMotion.TOAST_ENTER_MS in 220..300)
        assertTrue(GlassMotion.TOAST_EXIT_MS in 160..240)
        assertTrue(GlassMotion.TOAST_EXIT_MS < GlassMotion.TOAST_ENTER_MS)
        assertTrue(GlassMotion.EXIT_MS < GlassMotion.ENTER_MS)
        assertTrue(GlassMotion.CARD_STAGGER_MS in 40..80)
        assertTrue(GlassMotion.CARD_TRAVEL_DP in 12..24)
        // 两颗底部按钮的「碰撞—越过—余震回位」必须保留，不能退化成短距离滑入。
        assertEquals(118, GlassMotion.COLLIDE_TRAVEL_DP)
        assertEquals(210, GlassMotion.COLLIDE_DELAY_MS)
        assertEquals(180, GlassMotion.COLLIDE_FADE_MS)
        assertTrue(GlassMotion.PRESS_SCALE in 0.97f..0.99f)
        assertTrue(GlassMotion.PRESS_ALPHA in 0.90f..0.96f)
        val gm = source("src/main/kotlin/com/extractkit/app/GlassMotion.kt")
        for (fn in listOf("pressUp", "cardLift", "buttonLift", "toastIn")) {
            assertTrue("$fn should be a damped spring", gm.contains("fun $fn(): FiniteAnimationSpec<Float> = spring("))
        }
        assertTrue(gm.contains("fun buttonLift(): FiniteAnimationSpec<Float> = spring(dampingRatio = 0.52f, stiffness = 620f, visibilityThreshold = 0.4f)"))
        assertTrue(gm.contains("fun collideFade(): FiniteAnimationSpec<Float> = tween(COLLIDE_FADE_MS, easing = EASE_OUT)"))
        assertTrue(gm.contains("fun exit(): FiniteAnimationSpec<Float> = tween(EXIT_MS, easing = EASE_OUT)"))
        for (removed in listOf("sheetLift", "sheetDrop", "SHEET_OPEN_DAMPING", "SHEET_CLOSE_DAMPING", "SHEET_OPEN_STIFFNESS", "SHEET_CLOSE_STIFFNESS")) {
            assertFalse("elastic sheet token must stay deleted: $removed", gm.contains(removed))
        }
        assertTrue("the original drawer curve is shared by the sheet and download capsule", gm.contains("val EASE_DRAWER = CubicBezierEasing(0.32f, 0.72f, 0f, 1f)"))
        assertTrue(gm.contains("val EASE_STATE = CubicBezierEasing(0.4f, 0f, 0.2f, 1f)"))
        assertFalse("no ease-in acceleration anywhere in the shared system", gm.contains("EASE_IN"))
    }

    @Test fun gooeyTabUsesSplitEdgesLowContrastShellAndSofterBlur() {
        assertTrue(GlassMotion.TAB_LEAD_MS == 280)
        assertTrue(GlassMotion.TAB_TRAIL_MS == 500)
        assertTrue(GlassMotion.TAB_TRAIL_DELAY_MS == 80)
        val gm = source("src/main/kotlin/com/extractkit/app/GlassMotion.kt")
        assertTrue(gm.contains("EASE_TAB_LEAD = CubicBezierEasing(0.5f, 0f, 0.2f, 1f)"))
        assertTrue(gm.contains("EASE_TAB_TRAIL = CubicBezierEasing(0.34f, 1.56f, 0.64f, 1f)"))
        assertTrue(gm.contains("fun <T> tabLead(): androidx.compose.animation.core.TweenSpec<T> = tween(TAB_LEAD_MS, easing = EASE_TAB_LEAD)"))
        assertTrue(gm.contains("tween(TAB_TRAIL_MS, delayMillis = TAB_TRAIL_DELAY_MS, easing = EASE_TAB_TRAIL)"))
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        assertTrue(tabs.contains("updateTransition(targetState = idx, label = \"tabWorm\")"))
        val tabFlow = tabs.replace(Regex("\\s+"), " ")
        assertTrue(tabFlow.contains("else if (targetState > initialState) GlassMotion.tabTrail() else GlassMotion.tabLead()"))
        assertTrue(tabFlow.contains("else if (targetState > initialState) GlassMotion.tabLead() else GlassMotion.tabTrail()"))
        assertTrue(tabs.contains("val pillW = if (reducedMotion) indW else (maxWidth - leftInset - rightInset).coerceIn(0.dp, maxWidth)"))
        val pill = tabs.substringAfter("val pillX").substringBefore("Row(Modifier.fillMaxSize())")
        assertTrue(pill.contains(".width(pillW)"))
        assertTrue(pill.contains(".background(indColor)"))
        assertFalse("sliding pill must not draw an outline", pill.contains(".border("))
        assertFalse("tab shell must not keep the old 1dp border", tabs.contains(".border(1.dp, TabPal.divider"))
        assertTrue("tab shell border is thinner and half as opaque", tabs.contains(".border(0.5.dp, TabPal.divider.copy(alpha = TabPal.divider.alpha * 0.5f), RoundedCornerShape(32.dp))"))
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        val bar = main.substringAfter("internal fun Modifier.glassBar(").substringBefore("@Composable\nprivate fun GlassGroup")
        assertTrue(bar.contains("blur(5.dp.toPx())"))
        assertTrue(bar.contains("colorControls(saturation = 1.8f)"))
        assertFalse(bar.contains("blur(10.dp.toPx())"))
        assertFalse(bar.contains("blur(20.dp.toPx())"))
    }

    @Test fun productionEntryIsOriginalComposeChrome() {
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        assertTrue(main.contains("setContent {"))
        assertFalse("生产入口必须回到原版 Compose，而不是 Rust 场景", main.contains("RustAppRoot("))
        assertTrue(main.contains("GlassHome(") && main.contains("FloatingTabBar(") && main.contains("DisclaimerGate("))
        assertTrue(main.contains("rememberReducedMotion()"))
        assertFalse("底部 toast 浮层不得回流", main.contains("heldToast") || main.contains("GlassMotion.toastIn("))
    }

    @Test fun glassShadowsRideTheSurfaceInsteadOfWaitingForEnterToFinish() {
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        val glass = main.substringAfter("internal fun Modifier.glass(").substringBefore("/** 与 glass 同款玻璃")
        val flat = main.substringAfter("internal fun Modifier.glassFlat(").substringBefore("private fun DrawScope.glassEdge")
        val sheet = main.substringAfter("internal fun Modifier.glassSheet(").substringBefore("/** 背景层")
        for ((name, body) in listOf("glass" to glass, "glassFlat" to flat, "glassSheet" to sheet)) {
            assertFalse("$name must not fade its shadow out while sampling is static", body.contains("shadowIn"))
            assertFalse("$name must not target shadow alpha from static", body.contains("targetValue = if (static)"))
            assertFalse("$name must not own a shadow animation that starts after the enter transition", body.contains("animateFloatAsState") || body.contains("SHADOW_MS"))
            assertTrue("$name keeps only realtime sampling gated by static", body.contains("if (!static) {"))
        }
        // 固定阴影强度；放大镜/模糊由 static 单独控制，不再影响投影是否出现。
        assertTrue(glass.contains("alpha = if (EkTheme.dark) 1f else 0.8f"))
        assertTrue(flat.contains("alpha = if (EkTheme.dark) 0.9f else 0.7f"))
        assertTrue(sheet.contains("color = Color.Black.copy(alpha = shadowAlpha)"))
        assertTrue("sheets keep their original shadow defaults", sheet.contains("shadowAlpha: Float = 0.28f"))
        assertTrue(sheet.contains("castShadow: Boolean = true,"))
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        // 9.650：找包形变和下载胶囊入场全程保留实时采样，不再按进度临时抽掉 blur/lens。
        assertTrue(tabs.contains(".then(Modifier.glass(backdrop, shape))"))
        assertTrue(tabs.contains(".glassFlat(backdrop, surfaceShape)"))
        assertFalse(tabs.contains("static = cap < 0.99f"))
        assertFalse(tabs.contains("static = matched && morph < 0.995f"))
    }

    @Test fun disablingACompositeGlassSurfaceNeverDimsItsContent() {
        val press = source("src/main/kotlin/com/extractkit/app/GlassPress.kt")
        // 9.650 回归：结果卡匹配后整个 surface 都 enabled=false。
        // 禁用只能关闭手势，不能再给玻璃层乘 0.55 把黑字洗灰。
        assertFalse("disabled press must not multiply surface opacity", press.contains("else 0.55f"))
        assertTrue(press.contains("alpha = if (enabled) 1f - (1f - GlassMotion.PRESS_ALPHA) * press else 1f"))
        assertTrue("pressed feedback remains animated", press.contains("targetValue = if (pressed && enabled) 1f else 0f"))
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        assertTrue("the morph surface disables only its gesture after matching", tabs.contains(".glassClickable(enabled = !matched && !matching, onClick = onMatch)"))
        assertFalse("result content must not carry its own opacity fade", tabs.contains("alpha=reveal"))
    }

    @Test fun settledWrappersReleaseTheirOffscreenLayers() {
        // 根因回归：图层按 layout bounds 离屏合成，会硬裁内部 drawBackdrop 的阴影。
        // 9.650：动画期间也给图层每边 48dp 的余量；落定后照旧撤层，不长期占内存。
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        val press = source("src/main/kotlin/com/extractkit/app/GlassPress.kt")
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        assertTrue(press.contains("val pressLayer by remember { derivedStateOf { pressState.value > 0f } }"))
        assertTrue(press.contains(".then(if (pressLayer) Modifier.shadowSafeLayer(margin = 48.dp) {"))
        assertTrue("press still animates while held", press.contains("targetValue = if (pressed && enabled) 1f else 0f"))
        assertFalse("the press tier must not fall back to a tight graphics layer", press.contains("graphicsLayer {"))
        val mainCode = compact(main)
        assertEquals("all three entrance wrappers use padded layers", 3, count(mainCode, "returnif(animating)Modifier.shadowSafeLayer(margin=48.dp){"))
        assertTrue(mainCode.contains("returnif(animating)Modifier.shadowSafeLayer(margin=48.dp){translationX=travel.dp.toPx()"))
        assertTrue(mainCode.contains("returnif(animating)Modifier.shadowSafeLayer(margin=48.dp){alpha=fadetranslationY=(1f-lift)"))
        assertTrue(mainCode.contains("returnif(animating)Modifier.shadowSafeLayer(margin=48.dp){alpha=p.valuetranslationY=(1f-p.value)"))
        assertFalse("no entrance wrapper keeps the old tight layer", mainCode.contains("this.graphicsLayer"))
        assertTrue(main.contains("val animating by remember { derivedStateOf { travel != 0f || fade != 1f } }"))
        assertTrue(main.contains("val animating by remember { derivedStateOf { lift != 1f || fade != 1f } }"))
        assertTrue(main.contains("val animating by remember { derivedStateOf { p.value < 1f } }"))
        assertTrue(tabs.contains("private fun Modifier.revealLayer(progress: State<Float>): Modifier"))
        assertEquals("calibration actions and download capsule both use the gated layer", 2, count(tabs, ".revealLayer(cap)"))
        assertTrue(tabs.contains("Modifier.shadowSafeLayer(margin = 48.dp)"))
        assertTrue(tabs.contains("val animating by remember { derivedStateOf { progress.value < 1f } }"))
        assertFalse("the settled shape must not keep the old always-on cap layer", tabs.contains("translationY = (1f - cap)"))
    }

    @Test fun floatingTabBarEntranceKeepsShadowInsidePaddedLayer() {
        // 根因回归：底栏弹出时 .alpha 只按底栏布局尺寸生成离屏图层，
        // glassBar 的 36dp 投影 + 14dp 下偏在动画期间被直边裁掉；静止时 alpha=1 撤层所以正常。
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        val code = compact(tabs)
        assertTrue(
            "bar enters through a shadow-safe layer",
            code.contains(".offset(y=barOffset).then(if(barAnimating)Modifier.shadowSafeLayer(margin=96.dp){alpha=barAlpha}elseModifier)")
        )
        assertTrue(
            "bar drops the offscreen layer once settled",
            code.contains("valbarAnimatingbyremember{derivedStateOf{barOffset!=0.dp||barAlpha!=1f}}")
        )
        assertFalse("bar must not alpha-composite in its tight layout bounds", code.contains(".offset(y=barOffset).alpha(barAlpha)"))
        assertTrue("padding clears the full 36dp shadow radius and its 14dp downward offset", 96 >= 36 * 2 + 14)
    }

    @Test fun paddedLayerKeepsLayoutButGrowsOnlyOffscreenTexture() {
        // 图层每边多 m，布局仍报告原宽高；内容反向移 -m，故视觉位置和手势范围不变。
        val safe = compact(source("src/main/kotlin/com/extractkit/app/ShadowSafeLayer.kt").replace(Regex("//[^\\n]*"), ""))
        assertTrue(safe.contains("internalfunModifier.shadowSafeLayer(margin:Dp,layer:GraphicsLayerScope.()->Unit,):Modifier=this.layout{measurable,constraints->"))
        assertTrue(safe.contains("valmarginPx=margin.roundToPx()"))
        assertTrue(safe.contains("valextra=marginPx*2"))
        assertTrue(safe.contains("if(value==Constraints.Infinity)Constraints.Infinity"))
        assertTrue(safe.contains("minWidth=grown(constraints.minWidth),maxWidth=grown(constraints.maxWidth)"))
        assertTrue(safe.contains("layout(width=(placeable.width-extra).coerceAtLeast(0),height=(placeable.height-extra).coerceAtLeast(0),){"))
        assertTrue(safe.contains("placeable.place(-marginPx,-marginPx)"))
        // 离屏层在 padding 之外，测到的是内容 + 2m；不是把 padding 画进 glass 之后。
        assertTrue(safe.contains(".graphicsLayer(layer).padding(margin)"))
        // drawBackdrop 的 ShadowNode 最多向两侧铺 radius*2（+默认向下 offset r/6）。
        // 应用内可按压玻璃最大 radius=18dp，48dp 足以包住阴影，余量留给不同密度取整。
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        assertTrue(main.contains("radius = 18.dp"))
        assertTrue(48 >= 18 * 2 + 18.0 / 6)
    }

    @Test fun thanksSignatureIsInlineAndBreathesWarmLight() {
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        val glow = source("src/main/kotlin/com/extractkit/app/ThanksGlow.kt")
        val thanks = compact(tabs.substringAfter("internal fun TabThanks(").substringBefore("internal const val TAB_BAR_HEIGHT_DP"))
        val call = thanks.indexOf("ThanksGlowSignature()")
        assertTrue("the signature is called on the thanks page", call > 0)
        assertTrue("it comes after every acknowledgement card", call > thanks.lastIndexOf("RoundedBox(backdrop)"))
        assertEquals("the signature itself has no card, pill, or background", 0, count(compact(glow), "RoundedBox(") + count(compact(glow), "glassFlat(") + count(compact(glow), "background("))
        assertTrue(glow.contains("internal const val THANKS_TO_USERS = \"以及每位提供日志和意见的使用者\""))
        assertTrue("night uses the approved warm-white core and edge glow", glow.contains("Color(0xFFF8F5EE)") && glow.contains("Color(0xFFFFEDD4)") && glow.contains("Color(0xFF99958E)"))
        assertTrue("day swaps in readable warm bronze and amber instead of invisible white-on-white", glow.contains("Color(0xFF44362A)") && glow.contains("Color(0xFFD99455)"))
        assertTrue("the two themes interpolate together", glow.contains("val mix = EkTheme.mixCoarse.coerceIn(0f, 1f)"))
        // 注释里有排版空格，也有解释图层顺序的文字；契约只看实际代码。
        val glowCode = compact(glow.replace(Regex("//[^\\n]*"), "").replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), ""))
        assertEquals("three calls to the shared ink-tier renderer", 3, count(glowCode, "GlowInkTier(THANKS_TO_USERS,"))
        assertTrue("the ink tier blurs unbounded inside its alpha layer", glowCode.contains(".clearAndSetSemantics{}.graphicsLayer{alpha=strength*breath.value}.blur(radius,BlurredEdgeTreatment.Unbounded)"))
        assertEquals("each decorative tier drops semantics once", 1, count(glowCode, ".clearAndSetSemantics{}"))
        assertEquals("one crisp Text carries the actual inscription", 1, count(glowCode, "text=THANKS_TO_USERS"))
        assertTrue("breathing expands for 2.2s then returns", glow.contains("tween(2200, easing = CubicBezierEasing(0.42f, 0f, 0.58f, 1f))") && glow.contains("RepeatMode.Reverse"))
        assertTrue("reduced motion freezes at a soft glow", glow.contains("if (reduceMotion)") && glow.contains("mutableFloatStateOf(0.68f)"))
        assertTrue("core intensity shares the halo phase", glow.contains("val core = lerp(low, high, breath.value)"))
    }

    @Test fun sheetTimingLivesInTheRustSceneEngine() {
        val gm = compact(source("src/main/kotlin/com/extractkit/app/GlassMotion.kt"))
        assertTrue(gm.contains("constvalSHEET_ENTER_MS=420"))
        assertTrue(gm.contains("constvalSHEET_EXIT_MS=280"))
        for (removed in listOf("sheetLift", "sheetDrop", "SHEET_OPEN_DAMPING", "SHEET_CLOSE_DAMPING", "SHEET_OPEN_STIFFNESS", "SHEET_CLOSE_STIFFNESS")) {
            assertFalse("deleted sheet spring residue: $removed", gm.contains(removed))
        }
        val main = compact(source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt"))
        assertTrue(main.contains("setContent{"))
        assertFalse("入口不再委托 Rust 场景", main.contains("RustAppRoot("))
        assertTrue("原版 Compose 面板入退场动画已恢复", main.contains("AnimatedVisibility(visible=sheet!=null,") && main.contains("enter=sheetEnter,") && main.contains("exit=sheetExit,"))
        assertTrue(main.contains("GlassMotion.SHEET_ENTER_MS") && main.contains("GlassMotion.SHEET_EXIT_MS"))
        val store = compact(source("src/main/kotlin/com/extractkit/app/UiStore.kt"))
        for (removed in listOf("funsheetExit", "funsheetEnter", "SHEET_EXIT_MS", "SHEET_SPRING_", "SCRIM_EXIT_MS")) {
            assertFalse("retired timing residue: $removed", store.contains(removed))
        }
    }
}
