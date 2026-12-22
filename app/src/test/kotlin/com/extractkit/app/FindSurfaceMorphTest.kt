package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** 9.649：找包按钮到结果卡是同一表面的形变，不是两个节点的交接。 */
class FindSurfaceMorphTest {
    private fun source(rel: String): String {
        for (root in listOf(".", "..", "app", "extract-kit", "extract-kit/app")) {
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
        assertTrue("slot height is gated too", find.contains("targetValue = if (d.visible && revealDownload) 50.dp else 0.dp"))
        assertFalse("old ungated slot target must be gone", find.contains("targetValue = if (d.visible) 50.dp else 0.dp"))
        val dl = tabs.substringAfter("private fun DlGoCapsule(").substringBefore("internal fun TabFind(")
        assertTrue(dl.contains("reveal: Boolean"))
        assertTrue("pre-reveal alpha is zero, not absent", dl.contains("targetValue = if (reveal && visible && !exiting) 1f else 0f"))
                // 9.688（m11905）：双胶囊同一行 —— 左「下载全量包」、右「下载 boot.img」，共用一道 reveal。
        assertTrue("capsules are composed while gated so their enter springs from zero", compact(find).contains("if(d.visible){"))
                assertTrue("capsule keeps live glass during its enter/exit animations", dl.contains(".then(Modifier.glass(backdrop, shape))"))
        assertFalse("capsule must not swap to flat paint as cap approaches one", dl.contains("static = cap < 0.99f"))
    }

    @Test fun activeDownloadKeepsOnlySelectedCapsuleCentered() {
        assertEquals(ActiveDownload.NONE, activeDownload(false, false))
        assertEquals(ActiveDownload.FULL_OTA, activeDownload(true, false))
        assertEquals(ActiveDownload.BOOT_IMG, activeDownload(false, true))
        assertEquals(ActiveDownload.FULL_OTA, activeDownload(true, true))
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        val find = tabs.substringAfter("internal fun TabFind(").substringBefore("致谢页")
        val c = compact(find)
        assertTrue(c.contains("valactiveDl=activeDownload(fullOtaActive=FullOtaRunner.running||FullOtaRunner.complete||FullOtaRunner.error!=null,bootActive=d.running||d.complete||d.exiting||d.failed,)"))
        assertTrue(c.contains("valshowFull=activeDl!=ActiveDownload.BOOT_IMG"))
        assertTrue(c.contains("valshowBoot=activeDl!=ActiveDownload.FULL_OTA"))
        assertTrue(c.contains("if(showFull)DlCapsule("))
        assertTrue(c.contains("if(showBoot)DlCapsule("))
        assertTrue("the single remaining capsule is centered by the full-width slot", c.contains("Box(Modifier.align(Alignment.CenterHorizontally).height(slotH),contentAlignment=Alignment.Center,)"))
        assertEquals("exactly two guarded download entries", 2, count(find, "DlCapsule("))
    }

    @Test fun toastOverlayIsRetired() {
        val main = source("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt")
        val sheet = source("src/main/kotlin/com/extractkit/app/GlassSheets.kt")
        val tabs = source("src/main/kotlin/com/extractkit/app/KitTabs.kt")
        assertFalse(main.contains("heldToast") || main.contains("val toastBottomPad") || main.contains("GlassMotion.toastIn()"))
        assertFalse(sheet.contains("UiStore.toast("))
        assertFalse(tabs.contains("UiStore.toast("))
        assertTrue("原版 Compose 主界面已恢复", main.contains("setContent {") && !main.contains("setContent { RustAppRoot("))
        assertTrue("真实底部面板与免责声明仍在原 Compose 入口", main.contains("AnimatedVisibility(") && main.contains("SheetKind.LOADER -> LoaderSheet(") && main.contains("DisclaimerGate("))
        assertTrue("LoaderSheet 仍由原 Compose 绘制", sheet.contains("internal fun LoaderSheet(") && sheet.contains("fun Sheet("))
    }
}
