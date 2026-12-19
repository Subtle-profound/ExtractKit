package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.688（用户 m11708）：98260 链整条下架（payload/src/ek-core-uid0.c、ek98260-6.12/、
 * assets/payload/ek98260、docs/98260-flow.md 全删），全仓只剩 99491 tracefs 一份载荷。
 *
 * 钉四件事：下架物确实不在了 / 两个可执行模式都指向同一份 wacom 字节 /
 * PayloadCatalog 不再对外暴露 UID0·FAM·ADAPTIVE 这些符号 / 引擎按 wacom 取载荷、
 * 门口没有 UID0 这一档。真机未验证（无 adb 设备），这里只是静态契约。
 */
class SinglePayloadTest {
    private fun dir(rel: String): File =
        listOf("src/main/$rel", "app/src/main/$rel").map { File(it) }
            .firstOrNull { it.isDirectory || it.isFile }
            ?: error("找不到 $rel（cwd=" + File(".").absolutePath + "）")

    private fun assetsRoot(): File = dir("assets")

    private fun source(rel: String): String = dir("kotlin/com/extractkit/app/$rel").readText()

    @Test
    fun assetsCarryNoRetired98260Payloads() {
        val root = assetsRoot()
        assertFalse("payload/ek98260 目录必须不存在", File(root, "payload/ek98260").exists())
        assertFalse("payload/fam 目录必须不存在", File(root, "payload/fam").exists())
        val stray = root.walkTopDown().filter { it.isFile }
            .filter { it.name.startsWith("ek98260") }
            .map { it.relativeTo(root).invariantSeparatorsPath }.toList()
        assertTrue("不允许再随包带 98260 字节: $stray", stray.isEmpty())
        val rows = File(root, "SHA256SUMS.txt").readLines()
            .filter { it.isNotBlank() && it.contains("ek98260") }
        assertTrue("清单里不该再有 ek98260 行: $rows", rows.isEmpty())
    }

    @Test
    fun sourceTreeKeepsNo98260Sources() {
        // payload/ 在仓库根，测试 cwd 是 app 模块，所以用 ../payload。
        val payload = File("../payload/src")
        assertTrue("payload/src 必须能找到（cwd=" + File(".").absolutePath + "）", payload.isDirectory)
        assertFalse("payload/src/ek-core-uid0.c 必须已删", File(payload, "ek-core-uid0.c").exists())
        assertFalse("payload/src/ek98260-6.12 必须已删", File(payload, "ek98260-6.12").exists())
        // 99491 wacom 的源码不在 payload/src（只有 ek143204 与通用头），所以这里钉现在还
        // 在的那条链的源码目录。
        assertTrue("payload/src/ek143204 必须还在", File(payload, "ek143204").isDirectory)
    }

    @Test
    fun everyModeTargetsTheSingleWacomPayload() {
        assertTrue("Modes.ALL 不能为空", Modes.ALL.isNotEmpty())
        for (m in Modes.ALL) {
            assertEquals("payload/ek99491tracefs/ek99491tracefs-6.6", m.target.asset)
            assertTrue("模式 ${m.id} 必须拿 wacom 载荷", m.target === Payloads.wacomFor("6.6"))
        }
    }

    @Test
    fun catalogExposesOnePayloadForEveryFamily() {
        assertEquals(setOf("6.12", "6.1", "6.6"), Payloads.WACOM.keys)
        assertEquals("三个族键必须指向同一份 asset", 1, Payloads.WACOM.values.distinctBy { it.asset }.size)
        assertNotNull(Payloads.wacomFor("6.6"))
        assertNotNull("矩阵外的族也应该回落到共用载荷", Payloads.wacomFor("6.18"))
        val text = source("PayloadCatalog.kt")
        for (sym in listOf("val UID0", "val FAM", "FAM_612_RELEASES", "ADAPTIVE_612", "fun fam(", "fun uidChain(", "fun adaptive612(")) {
            assertFalse("PayloadCatalog 不应再有 $sym", text.contains(sym))
        }
        assertTrue(text.contains("payload/ek99491tracefs/ek99491tracefs-6.6"))
    }

    @Test
    fun engineRunsWacomPayloadAndGateHasNoUid0() {
        val engine = source("ExtractEngine.kt")
        assertTrue("引擎必须按 wacomFor 取载荷", engine.contains("val wp = Payloads.wacomFor(fam)"))
        for (sym in listOf("Payloads.UID0", "Payloads.uidChain", "Payloads.ADAPTIVE_612", "ek98260-6.6")) {
            assertFalse("ExtractEngine 不应再有 $sym", engine.contains(sym))
        }
        val gate = source("ChainGate.kt")
        assertFalse("ChainKind.UID0 已删", gate.contains("ChainKind.UID0"))
        assertEquals("门口只剩四条链", 4, ChainKind.values().size)
        assertTrue(gate.contains("ChainKind.EK99491 ->"))
        assertTrue(gate.contains("ChainKind.EK143204 ->"))
    }
}
