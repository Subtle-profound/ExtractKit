package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.681（用户 m09180「所有内核使用一套 payload」）：全内核只跑 ek98260 这一份。
 *
 * 钉四件事：assets 里不再有族内字节 / adaptive 候选；两个可执行模式的 target 都是它；
 * 随包清单不再列 payload/fam；目录与引擎都不再按族分流。真机未验证（无 adb 设备），
 * 这里只是静态契约 —— 能不能在具体内核上成功仍由 device.cfg 与真机决定。
 */
class SinglePayloadTest {
    private fun dir(rel: String): File =
        listOf("src/main/$rel", "app/src/main/$rel").map { File(it) }
            .firstOrNull { it.isDirectory || it.isFile }
            ?: error("找不到 $rel（cwd=" + File(".").absolutePath + "）")

    private fun assetsRoot(): File = dir("assets")

    private fun source(rel: String): String = dir("kotlin/com/extractkit/app/$rel").readText()

    @Test
    fun assetsCarryNoFamilyPayloads() {
        val root = assetsRoot()
        assertFalse("payload/fam 目录必须不存在", File(root, "payload/fam").exists())
        val stray = root.walkTopDown().filter { it.isFile }
            .filter { it.name.startsWith("ek98260-") }
            .map { it.relativeTo(root).invariantSeparatorsPath }.toList()
        assertTrue("不允许再随包带族内字节: $stray", stray.isEmpty())
        val famRows = File(root, "SHA256SUMS.txt").readLines()
            .filter { it.isNotBlank() && it.contains("payload/fam/") }
        assertTrue("清单里不该再有 payload/fam 行: $famRows", famRows.isEmpty())
    }

    @Test
    fun everyModeTargetsTheSinglePayload() {
        assertTrue("Modes.ALL 不能为空", Modes.ALL.isNotEmpty())
        for (m in Modes.ALL) {
            assertTrue("模式 ${m.id} 的 target 必须是 Payloads.UID0", m.target === Payloads.UID0)
            assertEquals("ek98260", m.target.name)
            assertEquals("payload/ek98260", m.target.asset)
        }
    }

    @Test
    fun catalogExposesNoFamilyRouting() {
        val text = source("PayloadCatalog.kt")
        for (sym in listOf("val FAM", "FAM_612_RELEASES", "ADAPTIVE_612", "fun fam(", "fun uidChain(", "fun adaptive612(")) {
            assertFalse("PayloadCatalog 不应再有 $sym", text.contains(sym))
        }
        assertTrue(text.contains("payload/ek98260"))
    }

    @Test
    fun engineRunsModeTargetAndGateNeedsCfg() {
        val engine = source("ExtractEngine.kt")
        assertTrue("引擎必须直接跑 mode.target", engine.contains("val pickedPayload = mode.target"))
        for (sym in listOf("Payloads.uidChain", "Payloads.fam(", "Payloads.ADAPTIVE_612", "ek98260-6.6")) {
            assertFalse("ExtractEngine 不应再有 $sym", engine.contains(sym))
        }
        assertTrue(engine.contains("val needsCfg = pickedPayload === Payloads.UID0"))
        val gate = source("ChainGate.kt")
        assertTrue(
            "UID0 门口只认 device.cfg",
            gate.contains("ChainKind.UID0 -> if (ConfigGen.cfgBytesForCurrentKernel(ctx) != null) null"),
        )
        assertFalse("ChainGate 不应再分族", gate.contains("Payloads.fam"))
    }
}
