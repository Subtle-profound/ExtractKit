package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class M6RunnerTest {
    private val g84 = "6.1.157-android14-11-g84ffa64b710b"
    private val g7db = "6.1.157-android14-11-g7db56fb8f741"
    private val geea = "6.1.157-android14-11-geea2a15bc40e"

    @Test fun profilesMatchSupportedReleasesOnly() {
        assertEquals("98260.json", M6Runner.profileFor(ChainKind.EK98260, g84))
        assertEquals("98260-g7db56fb8f741.json", M6Runner.profileFor(ChainKind.EK98260, g7db))
        assertNull("98260 is fixed on geea", M6Runner.profileFor(ChainKind.EK98260, geea))
        assertEquals("99490.profile", M6Runner.profileFor(ChainKind.EK99490, g84))
        assertEquals("99490-g7db56fb8f741.profile", M6Runner.profileFor(ChainKind.EK99490, g7db))
        assertEquals("99490-geea2a15bc40e.profile", M6Runner.profileFor(ChainKind.EK99490, geea))
        // 99490 已放宽到 6.1/6.6/6.12 GKI 家族（动态生成 profile 承载在通用模板名下）
        assertEquals("99490.profile", M6Runner.profileFor(ChainKind.EK99490, "6.6.118-android15-8-g0908354dac1b"))
        assertEquals("99490.profile", M6Runner.profileFor(ChainKind.EK99490, "6.12.58-android16-6-g142ddad31e60"))
        assertNull(M6Runner.profileFor(ChainKind.EK53361, g84))
        // 98260 算法与布局无关，5.15 探针符号齐全，已纳入可适配家族；99490 仍限 6.x。
        assertEquals("98260.json", M6Runner.profileFor(ChainKind.EK98260, "5.15.194-android13-8-gd1cdcc28f0f7"))
        assertNull(M6Runner.profileFor(ChainKind.EK99490, "5.15.194-android13-8-gd1cdcc28f0f7"))
        assertNull(M6Runner.profileFor(ChainKind.EK99490, "5.4.295-qgki-g0fb2656b2b50"))
    }

    @Test fun bundledRoutesCarryLoaderSwitch() {
        val root = listOf(File("src/main/assets/payload/m6/scripts"), File("app/src/main/assets/payload/m6/scripts")).first { it.isDirectory }
        val r98260 = File(root, "route98260.sh").readText()
        assertTrue(r98260.contains("EXTRACTKIT_LOADER"))
        assertTrue(r98260.contains("ek_finalize.sh"))
        assertFalse(r98260.contains("-c \"\$RFIN\""))
        val r99490 = File(root, "route99490.sh").readText()
        assertTrue(r99490.contains("lateload_unsupported"))
    }
}
