package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** 9.649：找包按钮到结果卡是同一表面的形变，不是两个节点的交接。 */
class FindSurfaceMorphTest {
    private fun source(rel: String): String {
        for (root in listOf(".", "app", "extract-kit", "extract-kit/app")) {
            val f = File(root, rel)
            if (f.isFile) return f.readText()
        }
        error("source not found: $rel")
    }

    private fun compact(s: String) = s.filterNot { it.isWhitespace() }
    private fun count(hay: String, needle: String): Int {
        var n = 0
        var at = hay.indexOf(needle)
        while (at >= 0) { n++; at = hay.indexOf(needle, at + needle.length) }
        return n
    }

    @Test fun matchAndResultAreOneSurfaceNotTwoBranches() {
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        val find = tabs.substringAfter("internal fun TabFind(").substringBefore("致谢页")
        val raw = tabs.substringAfter("private fun ColumnScope.FindMorphSurface(").substringBefore("private fun DlGoCapsule(")
        val c = compact(raw)
        assertFalse("old button must be gone", tabs.contains("private fun MatchBtn("))
        assertEquals("declaration plus one call site", 2, count(tabs, "FindMorphSurface("))
        assertTrue("only the morph surface renders inside TabFind", find.contains("FindMorphSurface("))
        assertFalse("do not remove the pill while waiting for result", find.contains("if (!matched) {"))
        assertFalse("no stand-in fade card", find.contains("morphAlpha"))
        assertTrue("pill and result are ordinary children of one standard Layout", c.contains("Layout(content={Box(Modifier.width(pillW).height(pillH)") && c.contains("if(matched||morph>0f){Box(Modifier.fillMaxWidth()){Column("))
        assertFalse("manual subcomposition froze child state on device", c.contains("subcompose(") || c.contains("SubcomposeLayout"))
        assertFalse("no nested shaped graphics layer may wash out the result content", c.contains("clip=trueshape=surfaceShape"))
        assertTrue("glass and shadow ride the same morphing node with live effects throughout", c.contains(".glassFlat(backdrop,surfaceShape)"))
        assertFalse("never switch the morphing card from live glass to flat static paint mid-flight", c.contains("static=matched"))
        assertTrue("the surface stays clickable only before matching starts", c.contains(".glassClickable(enabled=!matched&&!matching,onClick=onMatch)"))
    }

    @Test fun surfaceInterpolatesGeometryMonotonicallyAndRevealsContentInside() {
        val gm = source("src/main/kotlin/com/extractkit/app/GlassMotion.kt")
        assertTrue(gm.contains("const val SHAPE_MORPH_MS = 620"))
        assertTrue(gm.contains("const val SHAPE_RADIUS_MS = 500"))
        assertTrue("morph easing lands without overshoot/rebound", gm.contains("val EASE_SHAPE = CubicBezierEasing(0.22f, 1f, 0.36f, 1f)"))
        assertFalse("no overshooting curve remains on shape morph", gm.contains("val EASE_SHAPE = CubicBezierEasing(0.34f, 1.56f, 0.64f, 1f)"))
        assertTrue(gm.contains("fun shapeMorph(): FiniteAnimationSpec<Float> = tween(SHAPE_MORPH_MS, easing = EASE_SHAPE)"))
        assertTrue(gm.contains("fun shapeRadius(): FiniteAnimationSpec<Float> = tween(SHAPE_RADIUS_MS, easing = EASE_OUT)"))
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        val raw = tabs.substringAfter("private fun ColumnScope.FindMorphSurface(").substringBefore("private fun DlGoCapsule(")
        val c = compact(raw)
        assertTrue("corner radius travels from 25dp to 15dp on the same shape", c.contains("(25.dp+(15.dp-25.dp)*radiusMorph.coerceIn(0f,1f)).toPx()"))
        assertTrue("width grows from the pill to the parent width", c.contains("valwidthPx=pillWpx+(constraints.maxWidth-pillWpx).coerceAtLeast(0)*morph.coerceIn(0f,1f)"))
        assertTrue("height follows the measured result height without shrinking back", c.contains("valheightPx=pillHpx+(targetH-pillHpx)*morph.coerceIn(0f,1f)"))
        assertFalse("geometry must never extrapolate beyond its final size", c.contains("1.06f"))
        assertTrue("result is measured at final width so height never reflows", c.contains("Constraints.fixedWidth(constraints.maxWidth)"))
        assertFalse("no opacity fade is applied to the result content", c.contains("alpha=reveal"))
        assertFalse("no cached reveal state remains in a manual child slot", c.contains("rememberUpdatedState(contentReveal)"))
        assertTrue("result is a normal child, revealed by the growing clip with full opacity", c.contains("if(matched||morph>0f){Box(Modifier.fillMaxWidth()){Column(Modifier.fillMaxWidth().padding(horizontal=15.dp,vertical=12.dp),content=result,)}"))
        assertTrue("pill and result are both measured by the same standard Layout", c.contains("valpillPlaceable=measurables.first().measure(Constraints.fixed(pillWpx,pillHpx))") && c.contains("valresultPlaceable=measurables.getOrNull(1)?.measure(Constraints.fixedWidth(constraints.maxWidth))"))
        assertTrue("collapsed surface never composes result text into semantics", c.contains("if(matched||morph>0f){Box(Modifier.fillMaxWidth())"))
        assertFalse("the morphing surface must not fade its text to a lighter colour", c.contains("contentReveal"))
        assertTrue(tabs.contains("else GlassMotion.shapeMorph()"))
        assertTrue(tabs.contains("else GlassMotion.shapeRadius()"))
        assertTrue(tabs.contains("label = \"resultMorph\""))
        assertTrue(tabs.contains("label = \"resultRadius\""))
        assertTrue("reduce motion snaps both shape tracks", count(tabs, "reducedMotion) androidx.compose.animation.core.snap() else GlassMotion.shape") == 2)
    }

    @Test fun downloadCapsuleStaysComposedButWaitsForSurfaceToLand() {
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        val find = tabs.substringAfter("internal fun TabFind(").substringBefore("致谢页")
        assertTrue(find.contains("val revealDownload = matched && (reducedMotion || morphLanded.value)"))
        assertTrue("only forward animation completion opens the gate", find.contains("finishedListener = { if (matched) morphLanded.value = true }"))
        assertTrue("reverse or cancellation resets the landing flag", find.contains("LaunchedEffect(matched) { if (!matched) morphLanded.value = false }"))
        assertFalse("overshoot may cross 0.995 long before it lands", find.contains("morph >= 0.995f"))
        assertTrue("slot height is gated too", find.contains("targetValue = if (d.visible && revealDownload && anyDownloadVisible) 50.dp else 0.dp"))
        assertFalse("old ungated slot target must be gone", find.contains("targetValue = if (d.visible) 50.dp else 0.dp"))
        val dl = tabs.substringAfter("private fun DlGoCapsule(").substringBefore("internal fun TabFind(")
        assertTrue(dl.contains("reveal: Boolean"))
        assertTrue("pre-reveal alpha is zero, not absent", dl.contains("targetValue = if (reveal && visible && !exiting && !collapse) 1f else 0f"))
                // 9.688（m11905）：双胶囊同一行 —— 左「下载全量包」、右「下载 boot.img」，共用一道 reveal。
        assertTrue(
            "capsules are composed while gated so their enter springs from zero",
            compact(find).contains("if(d.visible){") &&
                compact(find).contains("Row(horizontalArrangement=Arrangement.Center,"),
        )
        assertEquals("门内两个 DlCapsule 调用（左全量包 / 右 boot.img）", 2, count(find, "DlCapsule("))
        assertEquals("两个下载胶囊都在同一道 reveal 门后面", 2, Regex("reveal = revealDownload,").findAll(find).count())
        assertEquals("两个胶囊等宽（156dp）", 2, Regex("wideWidth = 156.dp,").findAll(find).count())
        assertTrue("capsule keeps live glass during its enter/exit animations", dl.contains(".then(Modifier.glass(backdrop, shape))"))
        assertFalse("capsule must not swap to flat paint as cap approaches one", dl.contains("static = cap < 0.99f"))
    }

    @Test fun toastSitsDirectlyOnTheBarWithoutProjection() {
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        assertTrue(main.contains("import androidx.compose.ui.draw.clipToBounds"))
        assertTrue(main.contains("val toastBottomPad = tabBarBottomPadding() + TAB_BAR_HEIGHT_DP.dp"))
        // 9.672：toast 去投影 —— 不再有投影半径/偏移/留白三件套，也不再为它预留透明边。
        assertFalse("toast keeps no shadow constants", main.contains("toastShadow"))
        assertFalse("toast reserves no shadow clearance", main.contains("Modifier.padding(toastShadowClearance),"))
        assertTrue("host sits the surface 10dp above the bar", main.contains("Modifier.padding(bottom = 10.dp).glassSheet("))
        assertTrue(main.contains("Modifier.fillMaxSize().padding(bottom = toastBottomPad).clipToBounds()"))
        assertFalse("fixed 96dp host let shadow spill over the bar", main.contains(".padding(bottom = 96.dp)"))
        val toast = main.substringAfter("// 9.672：全程用实时采样").substringBefore("// ── 首次启动免责声明")
        assertTrue("toast asks glassSheet for no projection", toast.contains("castShadow = false,"))
        assertTrue("toast keeps live sampling for its whole lifetime", toast.contains("static = false,"))
        val sheet = main.substringAfter("internal fun Modifier.glassSheet(").substringBefore("/** 背景层")
        assertTrue("every other sheet keeps its projection by default", sheet.contains("castShadow: Boolean = true,"))
        assertTrue(sheet.contains("shadow = if (!castShadow) {"))
        assertTrue(tabs.contains("internal const val TAB_BAR_HEIGHT_DP = 64"))
        assertTrue(tabs.contains("internal fun tabBarBottomPadding(): Dp"))
        val helper = compact(tabs.substringAfter("internal fun tabBarBottomPadding(): Dp").substringBefore("@Composable"))
        assertTrue(helper.contains("returnif(navInset>0)8.dp+with(density){navInset.toDp()}else28.dp"))
        val bar = compact(tabs.substringAfter("internal fun FloatingTabBar(").substringBefore("val px ="))
        assertTrue(bar.contains("valbottomPad=tabBarBottomPadding()"))
        assertTrue("bar keeps the shared height constant", tabs.contains(".height(TAB_BAR_HEIGHT_DP.dp)"))
        assertFalse("bar must not duplicate inset math", bar.contains("WindowInsets"))
    }
}
