package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 标定页搬进 Compose 后，逻辑里最容易回归的三块：十六进制输入、日志环形缓冲、profile 组装。
 * 三者都已抽成纯函数，这里不依赖 Android 运行时。
 */
class CalibrationModelTest {

    /** 内核地址超过 Long.MAX，必须按无符号解析（0xffffff... 直接写字面量在 Kotlin 里会 Value out of range）。 */
    private fun u(hex: String): Long = java.lang.Long.parseUnsignedLong(hex, 16)

    private val off = Offsets(
        itimerSize = 0x108, itimerNode = 0x78, itimerHead = 0x0, itimerElist = 0x10,
        itimerFiring = 0x20, itimerHandling = 0x28, taskCred = 0x820, taskComm = 0x830,
        credSize = 0xb8, credUid = 0x8, credSecurity = 0x78, credUser = 0x80,
        credUserNs = 0x88, credUcounts = 0x90, credGroups = 0x98,
    )

    private val syms: Map<String, Long> = java.util.LinkedHashMap<String, Long>().apply {
        put("do_timer_create", u("ffffffc0803afc58"))
        put("kmem_cache_alloc_node", u("ffffffc080112233"))
        put("root_user", u("ffffffc0826c1f00"))
        put("init_ucounts", u("ffffffc0826c2000"))
        put("init_groups", u("ffffffc0826c2100"))
        put("panic_on_warn", u("ffffffc08216ae0c"))
        put("selinux_state", u("ffffffc0823ba418"))
        put("init_user_ns", u("ffffffc0826c1f40"))
    }

    @Test
    fun parseHexHandlesPrefixAndJunk() {
        assertEquals(0x94, parseHex("0x94", 0))
        assertEquals(0x94, parseHex("94", 0))
        assertEquals(0x94, parseHex(" 0X94 ", 0))
    }

    @Test
    fun parseHexFallsBackOnEmptyOrInvalid() {
        assertEquals(7, parseHex(null, 7))
        assertEquals(7, parseHex("   ", 7))
        assertEquals(7, parseHex("zz", 7))
    }

    @Test
    fun ringAppendKeepsLastN() {
        val lines = mutableListOf<String>()
        repeat(1000) { ringAppend(lines, "line$it", 600) }
        assertEquals(600, lines.size)
        assertEquals("line400", lines.first())
        assertEquals("line999", lines.last())
    }

    @Test
    fun ringAppendAllKeepsLastN() {
        val lines = mutableListOf("seed0", "seed1")
        ringAppendAll(lines, (0 until 1000).asSequence().map { "line$it" }, 600)
        assertEquals(600, lines.size)
        assertEquals("line400", lines.first())
        assertEquals("line999", lines.last())
    }

    @Test
    fun assembleProfileKeepsOnlyRequiredSymbols() {
        val p = assembleProfile(
            release = "6.6.118-android15-8",
            syms = syms,
            off = off,
            measured = ConfigGen.Measured(
                timerSiteOffset = 0x94, credSiteLow21 = 0x38458, taskAllocLow21 = 0x1CB240,
                taskAllocBytes = 0x12C0,
            ),
            timerAbs = u("ffffffc0803afcec"),
            credAbs = u("ffffffc080238458"),
            timerFallback = 0x94,
        )
        assertEquals(ConfigGen.REQUIRED_SYMBOLS.size, p.symbols.size)
        assertEquals(u("ffffffc0803afcec"), p.timerLink)
        assertEquals(u("ffffffc080238458"), p.credLink)
        assertEquals("6.6.118-android15-8", p.release)
    }

    @Test
    fun assembleProfileFallsBackToSymbolPlusOffset() {
        val p = assembleProfile(
            release = "?",
            syms = syms,
            off = off,
            measured = ConfigGen.Measured(timerSiteOffset = 0x5c),
            timerAbs = null,
            credAbs = null,
            timerFallback = 0x5c,
        )
        assertEquals(u("ffffffc0803afc58") + 0x5c, p.timerLink)
        assertEquals(0L, p.credLink)
        assertEquals(ConfigGen.Baseline.release, p.release)
    }

    @Test
    fun assembleProfileWithEmptySymsProducesNoSymbolTable() {
        val p = assembleProfile(
            release = "x", syms = emptyMap(), off = off,
            measured = ConfigGen.Measured(), timerAbs = null, credAbs = null, timerFallback = 0x94,
        )
        assertEquals(0, p.symbols.size)
    }

    // 9.702：六条链展示与动态适配联动的纯契约（不依赖 Android 运行时）。
    @Test
    fun chainNamesCoverAllSixChainsInStableOrder() {
        assertEquals(6, CHAIN_NAMES.size)
        assertEquals("53361 AF_UNIX GC", CHAIN_NAMES[0])
        assertEquals("98260 POSIX-timer", CHAIN_NAMES[4])
        assertEquals("99490 Wacom-write", CHAIN_NAMES[5])
        assertEquals("53361 AF_UNIX GC,99235 tracefs,99491 Wacom,143204 OOO-queue,98260 POSIX-timer,99490 Wacom-write", CHAIN_NAMES.joinToString(","))
    }

    @Test
    fun chainHintReflectsDynamic98260And99490Layouts() {
        assertTrue(CHAIN_HINT.contains("98260"))
        assertTrue(CHAIN_HINT.contains("动态生成"))
        assertTrue(CHAIN_HINT.contains("99490"))
        assertTrue(CHAIN_HINT.contains("6.1/6.6/6.12"))
    }

    // N/6 汇总结论文案必须点出两条 M6 链动态生成；钉在源码结构上，防文案回归。
    @Test
    fun verdictTextReflectsDynamic98260And99490() {
        val model = java.io.File("src/main/kotlin/com/extractkit/app/CalibrationModel.kt").readText()
        val tab = java.io.File("src/main/kotlin/com/extractkit/app/KitTabs.kt").readText()
        val verdictLine = model.lineSequence().first { it.contains("verdict = \"✓ 本机有 \" + chainOk") }
        assertTrue(verdictLine.contains("/6 条链拿到了可用参数"))
        assertTrue(verdictLine.contains("98260/99490 可按本机 boot 动态生成"))
        assertTrue(verdictLine.contains("旧 device.cfg 不再是门槛"))
        // 汇总必须真的展示给用户，不能只算不显。
        assertTrue(tab.contains("Text(model.verdict!!") && tab.contains("model.verdictOk"))
    }
}
