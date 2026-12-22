package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 需求 4（m19074）：98260 / 99490 内置内核表渲染 D:/boot 全部内核，
 * 不再只列三台 6.1.157；按 M6Calib 家族门打「已适配 / 漏洞已修复」状态。
 * 逐 boot 证据见 docs/m6-boot-adaptation.md。
 */
class M6KernelSheetTest {
    private fun sheet(): String {
        for (root in listOf(".", "app", "extract-kit", "extract-kit/app")) {
            val f = File(root, "src/main/kotlin/com/extractkit/app/GlassSheets.kt")
            if (f.isFile) return f.readText()
        }
        error("GlassSheets.kt not found")
    }

    @Test fun `full boot kernel list replaces the three-kernel hardcoded table`() {
        val src = sheet()
        val table = src.substringAfter("private val M6_BOOT_KERNELS = listOf(").substringBefore("\n)")
        val rels = Regex("\"([^\"]+)\"").findAll(table).map { it.groupValues[1] }.toList()
        // D:/boot 去重 29 条 release（含 5.15 / 6.1 / 6.6 / 6.12 / 已修 geea / 无法解析镜像）。
        assertTrue("table holds every D:/boot kernel, got ${rels.size}", rels.size >= 25)
        for (needle in listOf(
            "5.15.194-android13-8-gd1cdcc28f0f7",
            "6.1.128-android14-11-g52c266270871",
            "6.1.157-android14-11-geea2a15bc40e",
            "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
            "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
            "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
            "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
        )) assertTrue("missing $needle", rels.contains(needle))
        assertFalse("old three-kernel table is gone", src.contains("val rels = listOf(\n                    \"6.1.157-android14-11-g84ffa64b710b\""))
    }

    @Test fun `kernel rows keep only the kernel version and local marker`() {
        val body = sheet().substringAfter("internal fun KernelSheet(")
        assertTrue(body.contains("RowItem(\"当前链路\", chain, SheetInk)"))
        assertTrue(body.contains("RowItem(\"当前内核\", cur, SheetInk)"))
        assertTrue(body.contains("RowItem(\"已适配内核\", \"\", SheetSub)"))
        assertTrue(body.contains("if (hit) \"本机\" else null"))
        for (noise in listOf("已内置", "需标定", "漏洞已修复", "本机可跑", "★ 本机", "当前内核不在表内")) {
            assertFalse("noise removed: $noise", body.contains(noise))
        }
        assertTrue(body.contains("M6_BOOT_KERNELS.map"))
        assertTrue(body.contains("M6Runner.profileFor(mk, rel)") == false)
    }
}
