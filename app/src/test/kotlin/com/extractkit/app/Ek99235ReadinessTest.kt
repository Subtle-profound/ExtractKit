package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.644：Ek99235 KASLR 开箱前置门、支持状态与 18 条内置表的 JVM 单测。
 */
class Ek99235ReadinessTest {

    private val noKaslrReleases = listOf(
        "6.1.128-android14-11-g52c266270871",
        "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
    )

    // g142ddad31e60 自 9.652 起已内置；表外用例必须有构建号但不在表中。
    private val outsideRelease = "6.12.58-android16-6-g123456789abc-abogki600000000-4k"

    @Test
    fun twoMissingKaslrEntriesFailByDefault() {
        assertEquals(setOf("g52c266270871", "g5fd39602326e"), Ek99235Table.NO_BUNDLED_KASLR)
        for (release in noKaslrReleases) {
            val e = Ek99235Table.forKernel(release)
            assertNotNull(release, e)
            assertFalse("$release 不应声明随包 KASLR", e!!.bundledKaslr)
            assertEquals(Ek99235Table.Readiness.NEEDS_KASLR, Ek99235Table.readiness(release))
            val gate = Ek99235.kaslrGate(
                kernel = release, tok = e.token, hit = e,
                manualSlide = false, bundledKaslr = false,
                localForgeSucceeded = false, localCalibrated = false,
            )
            assertNotNull("$release 默认应被 KASLR 前置门拦下", gate)
            assertFalse(gate!!.ok)
            assertEquals("EK99235_NO_KASLR", gate.stage)
            assertTrue(gate.detail.contains(release))
            assertTrue(gate.detail.contains(e.token))
            assertTrue(gate.detail.contains("标定"))
            assertTrue(gate.detail.contains("slide"))
            assertTrue(gate.detail.contains("SLIDE=auto"))
        }
    }

    @Test
    fun manualSlideOrLocalPolicyContinues() {
        for (release in noKaslrReleases) {
            val e = Ek99235Table.forKernel(release)!!
            // 手动 slide：就绪且前置门放行
            assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(release, manualSlide = true))
            assertNull(Ek99235.kaslrGate(
                kernel = release, tok = e.token, hit = e,
                manualSlide = true, bundledKaslr = false,
                localForgeSucceeded = false, localCalibrated = false,
            ))
            // 本地策略：已标定 → READY；kallsyms 锻造出 kaslr profile → 放行
            assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(release, localCalibrated = true))
            assertNull(Ek99235.kaslrGate(
                kernel = release, tok = e.token, hit = e,
                manualSlide = false, bundledKaslr = false,
                localForgeSucceeded = true, localCalibrated = true,
            ))
        }
        // 表外内核：未标定必须 NEEDS_CALIBRATION，手动 slide 也替代不了 99235 profile
        assertNull(Ek99235Table.forKernel(outsideRelease))
        assertEquals(Ek99235Table.Readiness.NEEDS_CALIBRATION, Ek99235Table.readiness(outsideRelease))
        assertEquals(Ek99235Table.Readiness.NEEDS_CALIBRATION, Ek99235Table.readiness(outsideRelease, manualSlide = true))
        assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(outsideRelease, localCalibrated = true))
        val blocked = Ek99235.kaslrGate(
            kernel = outsideRelease, tok = "g123456789abc", hit = null,
            manualSlide = false, bundledKaslr = false,
            localForgeSucceeded = false, localCalibrated = true,
        )
        assertNotNull(blocked)
        assertEquals("EK99235_NO_KASLR", blocked!!.stage)
        assertTrue(blocked.detail.contains(outsideRelease))
        assertTrue(blocked.detail.contains("g123456789abc"))
        assertNull(Ek99235.kaslrGate(
            kernel = outsideRelease, tok = "g123456789abc", hit = null,
            manualSlide = false, bundledKaslr = false,
            localForgeSucceeded = true, localCalibrated = true,
        ))
        // 表外内核手动 slide 但本地未标定：仍由 run() 的 EK99235_NO_KERNEL 拦下，readiness 不报 READY
        assertTrue(Ek99235Table.readiness(outsideRelease, manualSlide = true) != Ek99235Table.Readiness.READY)
    }

    @Test
    fun everyBundledKaslrEntryIsReadyByDefault() {
        val withKaslr = Ek99235Table.ENTRIES.filter { it.bundledKaslr }
        // 9.652：21 条里只有 NO_BUNDLED_KASLR 的两条缺 KASLR，故 19 条开箱 READY（含 g142）。
        assertEquals(19, withKaslr.size)
        assertTrue(withKaslr.any { it.token == "g142ddad31e60" })
        val kaslrTokens = Ek53361Table.ENTRIES.map { it.token }.toSet()
        for (e in withKaslr) {
            assertTrue("${e.token} 应有同 token 的 53361 profile", e.token in kaslrTokens)
            assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(e.release))
            assertNull(Ek99235.kaslrGate(
                kernel = e.release, tok = e.token, hit = e,
                manualSlide = false, bundledKaslr = true,
                localForgeSucceeded = false, localCalibrated = false,
            ))
        }
        // 缺随包 KASLR 的两条在 53361 表里没有同 token profile
        for (tok in Ek99235Table.NO_BUNDLED_KASLR) assertFalse(tok in kaslrTokens)
    }

    @Test
    fun entriesUniqueAndStatusMatchesComments() {
        val entries = Ek99235Table.ENTRIES
        assertEquals(21, entries.size)
        assertEquals(21, entries.map { it.token }.toSet().size)
        assertEquals(21, entries.map { it.file }.toSet().size)
        // 注释/README 自称「同族模板近似」或「inherited 待核验」的条目必须是 CANDIDATE
        assertEquals(
            setOf("g19a495a97bff", "g3306a328b7be", "g52c266270871", "g5fd39602326e"),
            entries.filter { it.support == Ek99235Table.Support.CANDIDATE }.map { it.token }.toSet(),
        )
        // 没有任何 99235 真机整链通过证据：全部不得标 TESTED
        assertTrue(entries.none { it.support == Ek99235Table.Support.TESTED })
        // 注释写明「原生 kallsyms / 七键全从 kallsyms」的条目为 VERIFIED
        listOf("g1717db422626", "gaaa383620ebf", "g08de1e2b38ba", "g2646292297b1", "g893e848657cc", "g142ddad31e60").forEach { tok ->
            assertEquals(tok, Ek99235Table.Support.VERIFIED, entries.first { it.token == tok }.support)
        }
        // 缺随包 KASLR 的两条同时是候选（同族模板近似）
        Ek99235Table.NO_BUNDLED_KASLR.forEach { tok ->
            val e = entries.first { it.token == tok }
            assertEquals(Ek99235Table.Support.CANDIDATE, e.support)
            assertFalse(e.bundledKaslr)
        }
        // UI 标签不得把内置项一律说成「已适配」
        assertTrue(entries.none { Ek99235Table.supportLabel(it.support) == "已适配" })
        assertFalse(Ek99235Table.supportLabel(Ek99235Table.Support.VERIFIED).contains("已适配"))
        assertTrue(Ek99235Table.supportLabel(Ek99235Table.Support.CANDIDATE).contains("真机"))
        assertEquals("已适配（真机通过）", Ek99235Table.supportLabel(Ek99235Table.Support.TESTED))
    }
}
