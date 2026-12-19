package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * release -> 分支 payload 的映射测试。
 *
 * 钉住三件事：
 *  1) 只认 主.次 两段，补丁号与构建串不参与（9.66 的坑：5.10.252-android12 被截成
 *     5.10.252，永远匹配不到 PER_FAMILY 的 5.10）；
 *  2) 不在矩阵内的一律 null（调用方回落字面版 payload，不猜）；5.10/5.15 随 HONOR
 *     链在 m16661 退役，现在 familyOf 对它们也返回 null；
 *  3) describe() 的话术要能解释「为什么没命中」，别让人对着日志猜。
 */
class ReleaseMatrixTest {

    @Test
    fun android12FiveTenParsesButIsNoLongerAMatrixFamily() {
        // 9.66 的坑（补丁号被当成族）仍要钉住：majorMinor 只取前两段。
        // m16661 起 5.10 退役，familyOf 必须返回 null（否则会去挑一条跑不动的链）。
        val rel = "5.10.252-android12-9-g3f1c2b7d8e9f-ab12345678"
        assertEquals("5.10", ReleaseMatrix.majorMinor(rel))
        assertNull(ReleaseMatrix.familyOf(rel))
    }

    @Test
    fun android15SixSixMatches() {
        // 真机 PPG-AN00 的形态
        val rel = "6.6.118-android15-8-g2e6b9c3812c5-ab15114928-4k"
        assertEquals("6.6", ReleaseMatrix.familyOf(rel))
    }

    @Test
    fun android17SixEighteenMatches() {
        assertEquals("6.18", ReleaseMatrix.familyOf("6.18.21-android17-5-g0123456789ab-ab00000000"))
    }

    @Test
    fun patchNumberDoesNotLeakIntoFamily() {
        // 关键：不能因为 release 里有 .58 就把 family 算成 6.12.58
        assertEquals("6.12", ReleaseMatrix.familyOf("6.12.58-android16-6-gffffffffffff-ab11111111"))
        assertEquals("6.1", ReleaseMatrix.familyOf("6.1.157-android14-11-gffffffffffff-ab11111111"))
    }

    @Test
    fun unknownBranchFallsBackToNull() {
        assertNull(ReleaseMatrix.familyOf("6.7.1-android15-8-gdeadbeef-ab22222222"))
    }

    @Test
    fun emptyOrNullReleaseIsNull() {
        assertNull(ReleaseMatrix.majorMinor(null))
        assertNull(ReleaseMatrix.majorMinor(""))
        assertNull(ReleaseMatrix.majorMinor("   "))
        assertNull(ReleaseMatrix.familyOf(null))
    }

    @Test
    fun everyFamilyIsRecognisedByTheMatrix() {
        // 9.688（用户 m11708）：98260 链下架后只剩 99491 tracefs 一份载荷，三个族键都指向它。
        // 这里只校验族矩阵能认出四支，并确认每个族都能拿到同一份 wacom 字节。
        for (rel in listOf(
            "6.1.157-android14",
            "6.6.118-android15-8-g2e6b9c3812c5-ab15114928-4k",
            "6.12.58-android16",
            "6.18.21-android17-5-g0123456789ab-ab00000000",
        )) {
            assertNotNull("$rel 没命中任何族", ReleaseMatrix.familyOf(rel))
        }
        for (fam in listOf("6.1", "6.6", "6.12")) {
            assertNotNull("$fam 拿不到 wacom 载荷", Payloads.wacomFor(fam))
            assertEquals("payload/ek99491tracefs/ek99491tracefs-6.6", Payloads.wacomFor(fam)!!.asset)
        }
        assertNull(ReleaseMatrix.familyOf("6.7.1-android15-8-gdeadbeef-ab22222222"))
        assertTrue(ReleaseMatrix.describe("6.7.1-android15-8-gdeadbeef").contains("NO_CFG"))
    }

    @Test
    fun describeExplainsMiss() {
        val hit = ReleaseMatrix.describe("6.6.118-android15-8-g2e6b9c3812c5-ab15114928-4k")
        assertEquals(true, hit.contains("6.6"))
        assertEquals(true, hit.contains("-> family"))
        val miss = ReleaseMatrix.describe("6.7.1-android15-8-gdeadbeef")
        assertEquals(true, miss.contains("outside family matrix"))
        val bad = ReleaseMatrix.describe(null)
        assertEquals(true, bad.contains("cannot parse major.minor"))
    }
}
