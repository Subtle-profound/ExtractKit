package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 需求 4（m19074）：98260 / 99490 内置内核表渲染 D:/boot 全部内核，
 * 不再只列三台 6.1.157；按 M6Calib 家族门打「可动态生成 / 漏洞已修复」状态。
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

    @Test fun `kernel rows derive status from M6Calib family gates`() {
        val branch = sheet().substringAfter("ek98260 || ek99490 -> {").substringBefore("// EK-W1")
        assertTrue(branch.contains("M6_BOOT_KERNELS.forEach"))
        assertTrue(branch.contains("M6Calib.is98260Fixed(rel)"))
        assertTrue(branch.contains("M6Calib.adaptable99490(rel)"))
        assertTrue(branch.contains("M6Calib.adaptableKernel(rel)"))
        assertTrue(branch.contains("\"可动态生成\""))
        assertTrue(branch.contains("\"漏洞已修复\""))
        assertTrue("本机命中才亮星", branch.contains("hit -> \"★ 本机\""))
        assertTrue(branch.contains("M6Runner.profileFor(mk, rel)"))
    }
}
