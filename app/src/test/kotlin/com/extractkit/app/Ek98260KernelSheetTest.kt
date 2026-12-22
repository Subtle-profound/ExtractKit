package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 需求 4（m19074）：98260 / 99490 内置内核表渲染 D:/boot 全部内核，
 * 不再只列三台 6.1.157；按 Ek98260Calib 家族门打「已适配 / 漏洞已修复」状态。
 * 逐 boot 证据见 docs/m6-boot-adaptation.md。
 */
class Ek98260KernelSheetTest {
    private fun sheet(): String {
        for (root in listOf(".", "app", "extract-kit", "extract-kit/app")) {
            val f = File(root, "src/main/kotlin/com/extractkit/app/GlassSheets.kt")
            if (f.isFile) return f.readText()
        }
        error("GlassSheets.kt not found")
    }

    @Test fun `kernel sheet lists exactly the releases compiled into official timer`() {
        val src = sheet()
        assertTrue(src.contains("private val M6_BOOT_KERNELS = Ek98260Runner.SUPPORTED"))
        assertTrue("6.6.118-android15-8-g554929766a0d-abogki544555896-4k" in Ek98260Runner.SUPPORTED)
        assertTrue("6.1.157-android14-11-geea2a15bc40e" in Ek98260Runner.SUPPORTED)
        assertFalse("5.15.194-android13-8-gd1cdcc28f0f7" in Ek98260Runner.SUPPORTED)
    }

    @Test fun `kernel rows keep only the kernel version and local marker`() {
        val body = sheet().substringAfter("internal fun KernelSheet(")
        assertTrue(body.contains("RowItem(\"当前内核\", cur, SheetInk)"))
        assertTrue(body.contains("Sheet(kernelSheetTitle(selected), onClose)"))
        assertTrue(body.contains("if (hit) \"本机\" else null"))
        for (noise in listOf("已内置", "需标定", "漏洞已修复", "本机可跑", "★ 本机", "当前内核不在表内")) {
            assertFalse("noise removed: $noise", body.contains(noise))
        }
        assertTrue(body.contains("M6_BOOT_KERNELS.map"))
        assertTrue(body.contains("Ek98260Runner.profileFor(mk, rel)") == false)
    }

    @Test fun `sheet header names the selected chain not the running kernel`() {
        val names = mapOf(
            ChainKind.EK53361 to "53361 AF_UNIX GC",
            ChainKind.EK99235 to "99235 tracefs",
            ChainKind.EK99491 to "99491 Wacom",
            ChainKind.EK143204 to "143204 OOO-queue",
            ChainKind.EK98260 to "98260 POSIX-timer",
        )
        for ((kind, name) in names) {
            assertEquals(name, chainDisplayName(kind))
            assertEquals(name + " · 内置内核表", kernelSheetTitle(kind))
        }
        assertEquals(ChainKind.EK99491, selectedChainKind())
        assertEquals(ChainKind.EK53361, selectedChainKind(ek = true))
        assertEquals(ChainKind.EK99235, selectedChainKind(ek99235 = true))
        assertEquals(ChainKind.EK143204, selectedChainKind(ek143204 = true))
        assertEquals(ChainKind.EK98260, selectedChainKind(ek98260 = true))
        assertEquals(ChainKind.EK98260, selectedChainKind(wacom = true, ek98260 = true))
        val host = File("src/main/kotlin/com/extractkit/app/RustUiHost.kt").readText()
        val scene = File("../ui-rust/src/scene.rs").readText()
        // 新宿主把所选链路的名字写进 k_title；Rust 面板标题直接读 k_title，不再显示运行内核名。
        assertTrue(host.contains("o.put(\"k_title\", chainDisplayName(chain) + \" · 内置内核表\")"))
        assertTrue(host.contains("val chain = a.selectedKind()"))
        assertTrue(scene.contains("Sheet::Kernel => &self.s(\"k_title\")"))
        assertFalse(scene.contains("Sheet::Kernel => &self.s(\"kernel\")"))
    }
}
