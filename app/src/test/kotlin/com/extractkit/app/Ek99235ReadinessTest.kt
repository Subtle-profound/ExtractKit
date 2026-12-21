package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 99235 的开箱前置门：每条内置 release 都要有同 token 的 53361 KASLR profile；
 * 缺 KASLR、表外未标定、以及 slide 三个来源（手动/随包/本机锻造）逐条钉住。
 */
class Ek99235ReadinessTest {

    private val outsideRelease = "6.12.58-android16-6-g123456789abc-abogki600000000-4k"

    /** 表里已找不到缺 KASLR 的条目，这里合成一条把门禁本身钉死。 */
    private fun entryWithoutKaslr() = Ek99235Table.Entry(
        token = "g52c266270871",
        release = "6.1.128-android14-11-g52c266270871",
        file = "ek99235-g52c266270871.profile",
        support = Ek99235Table.Support.CANDIDATE,
        bundledKaslr = false,
    )

    @Test
    fun everyBundledEntryIsReadyByDefault() {
        assertEquals(emptySet<String>(), Ek99235Table.NO_BUNDLED_KASLR)
        val kaslrTokens = Ek53361Table.ENTRIES.map { it.token }.toSet()
        for (e in Ek99235Table.ENTRIES) {
            assertTrue("${e.token} 缺 53361 KASLR profile", e.token in kaslrTokens)
            assertTrue(e.bundledKaslr)
            assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(e.release))
            assertNull(
                Ek99235.kaslrGate(
                    kernel = e.release, tok = e.token, hit = e,
                    manualSlide = false, bundledKaslr = true,
                    localForgeSucceeded = false, localCalibrated = false,
                ),
            )
        }
    }

    @Test
    fun gateBlocksWhenNoSlideSourceExists() {
        val e = entryWithoutKaslr()
        val gate = Ek99235.kaslrGate(
            kernel = e.release, tok = e.token, hit = e,
            manualSlide = false, bundledKaslr = false,
            localForgeSucceeded = false, localCalibrated = false,
        )
        assertNotNull(gate)
        assertFalse(gate!!.ok)
        assertEquals("EK99235_NO_KASLR", gate.stage)
        assertTrue(gate.detail.contains(e.release))
        assertTrue(gate.detail.contains(e.token))
        assertTrue(gate.detail.contains("标定"))
        assertTrue(gate.detail.contains("slide"))
        assertTrue(gate.detail.contains("SLIDE=auto"))
        // 三个来源任一成立即放行：手动 slide / 随包 kaslr / 本机 kallsyms 锻造。
        assertNull(Ek99235.kaslrGate(e.release, e.token, e, true, false, false, false))
        assertNull(Ek99235.kaslrGate(e.release, e.token, e, false, true, false, false))
        assertNull(Ek99235.kaslrGate(e.release, e.token, e, false, false, true, false))
    }

    @Test
    fun outsideKernelNeedsCalibrationAndManualSlideAloneDoesNotHelp() {
        assertNull(Ek99235Table.forKernel(outsideRelease))
        assertEquals(Ek99235Table.Readiness.NEEDS_CALIBRATION, Ek99235Table.readiness(outsideRelease))
        assertEquals(
            Ek99235Table.Readiness.NEEDS_CALIBRATION,
            Ek99235Table.readiness(outsideRelease, manualSlide = true),
        )
        assertEquals(
            Ek99235Table.Readiness.READY,
            Ek99235Table.readiness(outsideRelease, localCalibrated = true),
        )
        val blocked = Ek99235.kaslrGate(
            kernel = outsideRelease, tok = "g123456789abc", hit = null,
            manualSlide = false, bundledKaslr = false,
            localForgeSucceeded = false, localCalibrated = true,
        )
        assertNotNull(blocked)
        assertEquals("EK99235_NO_KASLR", blocked!!.stage)
        assertTrue(blocked.detail.contains(outsideRelease))
        assertTrue(blocked.detail.contains("g123456789abc"))
        assertNull(
            Ek99235.kaslrGate(
                kernel = outsideRelease, tok = "g123456789abc", hit = null,
                manualSlide = false, bundledKaslr = false,
                localForgeSucceeded = true, localCalibrated = true,
            ),
        )
    }
}
