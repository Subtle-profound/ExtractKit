package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 需求 4：98260/99490 内置表按内核家族放宽，覆盖 D:/boot/ 全部 GKI boot。
 * 逐 boot 逆向证据见 docs/m6-boot-adaptation.md。
 */
class M6BootAdaptTest {
    private val adaptable = listOf(
        "6.1.128-android14-11-g52c266270871",
        "6.1.157-android14-11-g08de1e2b38ba",
        "6.1.157-android14-11-g2646292297b1",
        "6.1.157-android14-11-gce4e205aeafb",
        "6.6.30-android15-4k-g1717db422626",
        "6.6.89-android15-4k-g082e5a98dac1",
        "6.6.118-android15-8-g0908354dac1b",
        "6.6.139-android15-4k-g160d27909d27",
        "6.12.58-android16-6-g142ddad31e60",
        "6.12.69-android16-6-g5fd39602326e",
        "6.12.81-android16-6-g890797cbdad4",
    )

    @Test fun `adaptableKernel recognizes every GKI family`() {
        for (rel in adaptable) assertTrue(rel, M6Calib.adaptableKernel(rel))
        // 98260 算法与版本布局无关，5.15 两个 build 探针符号齐全，也纳入可适配家族。
        assertTrue(M6Calib.adaptableKernel("5.15.194-android13-8-gd1cdcc28f0f7"))
        assertTrue(M6Calib.adaptableKernel("5.15.197-g6cd3806ca286-dirty"))
        assertFalse(M6Calib.adaptable99490("5.15.194-android13-8-gd1cdcc28f0f7"))
        assertFalse(M6Calib.adaptableKernel("5.4.295-qgki-g0fb2656b2b50"))
    }

    @Test fun `both chains expose generic bundled template for all adaptable kernels`() {
        for (rel in adaptable) {
            assertEquals(rel, "98260.json", M6Runner.profileFor(ChainKind.EK98260, rel))
            assertEquals(rel, "99490.profile", M6Runner.profileFor(ChainKind.EK99490, rel))
        }
    }

    @Test fun `98260 covers 5_15 while 99490 stays at 6x families`() {
        assertEquals("98260.json", M6Runner.profileFor(ChainKind.EK98260, "5.15.194-android13-8-gd1cdcc28f0f7"))
        assertEquals("98260.json", M6Runner.profileFor(ChainKind.EK98260, "5.15.197-g6cd3806ca286-dirty"))
        assertNull(M6Runner.profileFor(ChainKind.EK99490, "5.15.194-android13-8-gd1cdcc28f0f7"))
        assertTrue(M6Calib.supported98260("5.15.194-android13-8-gd1cdcc28f0f7").contains("动态生成"))
    }

    @Test fun `98260 stays blocked only on fixed geea build`() {
        assertTrue(M6Calib.is98260Fixed("6.1.157-android14-11-geea2a15bc40e"))
        assertNull(M6Runner.profileFor(ChainKind.EK98260, "6.1.157-android14-11-geea2a15bc40e"))
        assertTrue(M6Calib.supported98260("6.1.157-android14-11-geea2a15bc40e").contains("已修复"))
        assertFalse(M6Calib.is98260Fixed("6.1.157-android14-11-g08de1e2b38ba"))
        assertNotNull(M6Runner.profileFor(ChainKind.EK98260, "6.6.118-android15-8-g0908354dac1b"))
    }

    @Test fun `loader coupling conclusions hold in bundled routes`() {
        val root = listOf(java.io.File("src/main/assets/payload/m6/scripts"), java.io.File("app/src/main/assets/payload/m6/scripts")).first { it.isDirectory }
        val r98260 = java.io.File(root, "route98260.sh").readText()
        assertTrue(r98260.contains("EXTRACTKIT_LOADER"))
        assertTrue(r98260.contains("late_load") || r98260.contains("lateload"))
        val r99490 = java.io.File(root, "route99490.sh").readText()
        assertTrue(r99490.contains("lateload_unsupported"))
        assertTrue(r99490.contains("finit_module") || r99490.contains("init_module"))
    }
}
