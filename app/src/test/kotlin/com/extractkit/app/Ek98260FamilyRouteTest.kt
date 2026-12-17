package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * 9.633: 98260 按族路由的契约。
 * - 6.12 旧族二进制只认 kernel_profile.h 里 3 条精确 release；表外回落通用 UID0/adaptive。
 * - g142 自 9.655 起迁到 adaptive 候选（ko_patch 输出权限修复），不得再被 fam() 选中。
 * - 6.6 族字节本机实测可用，族内全部放行。
 * - 6.18 已从 FAM 移除（那份字节是 EK-CORE 的另一套 CLI，不认 fake）。
 */
class Ek98260FamilyRouteTest {

    private val whitelist = listOf(
        "6.12.38-android16-5-gfde7767f6ef6-abogki481467632-4k",
        "6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k",
        "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
    )

    @Test
    fun sixTwelveRoutesOnlyWhitelistedExactReleases() {
        for (r in whitelist) {
            assertEquals("ek98260-6.12", Payloads.fam("6.12", r)?.name)
        }
        assertEquals(whitelist.toSet(), Payloads.FAM_612_RELEASES)
        assertNull(Payloads.fam("6.12", "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k"))
        assertNull(Payloads.fam("6.12", "6.12.58-android16-6-g000000000000-abogki000000000-4k"))
        assertNull(Payloads.fam("6.12", "6.12.81-android16-8-gabc"))
        assertNull(Payloads.fam("6.12"))
        // 全串匹配：大小写、尾随空白都不归一化
        assertNull(Payloads.fam("6.12", whitelist[0].uppercase()))
        assertNull(Payloads.fam("6.12", whitelist[0] + " "))
        assertNull(Payloads.fam("6.12", whitelist[0].removeSuffix("-4k")))
    }

    @Test
    fun sixSixRoutesWithinItsFamily() {
        assertEquals("ek98260-6.6", Payloads.fam("6.6", "6.6.118-android15-8-g554929766a0d-abogki544555896-4k")?.name)
        assertEquals("ek98260-6.6", Payloads.fam("6.6")?.name)
    }

    @Test
    fun sixOneSixEightAndOutOfMatrixFallBackToUid0() {
        assertNull(Payloads.fam("6.1", "6.1.157-android14-11-geea2a15bc40e"))
        assertNull(Payloads.fam("6.18", "6.18.21-android17-5-ge186062ea75f-abogki564062290-4k"))
        assertNull(Payloads.fam("6.18"))
        assertNull(Payloads.fam(null))
        assertFalse(Payloads.FAM.containsKey("6.18"))
        assertFalse(Payloads.FAM.containsKey("6.1"))
        assertEquals(setOf("6.6", "6.12"), Payloads.FAM.keys)
        assertEquals("ek98260", Payloads.UID0.name)
    }
}
