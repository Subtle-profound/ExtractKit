package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ManagerChoiceTest {

    private val labels = linkedMapOf(
        "com.sukisu.ultra" to "SukiSU",
        "io.milksu.manager" to "MilkSU",
        "me.weishu.kernelsu" to "KernelSU",
    )
    private val order = labels.keys.toList()

    @Test
    fun overrideWinsWhenInstalled() {
        val c = ManagerChooser.choose(
            override = "io.milksu.manager",
            installed = setOf("com.sukisu.ultra", "io.milksu.manager"),
            order = order,
            labels = labels,
        )
        assertEquals("io.milksu.manager", c.pkg)
        assertEquals("MilkSU", c.label)
        assertFalse(c.auto)
        assertEquals(ManagerChooser.REASON_MANUAL, c.reason)
        assertEquals(listOf("com.sukisu.ultra", "io.milksu.manager"), c.installed)
    }

    @Test
    fun overrideIgnoredWhenNotInstalled() {
        val c = ManagerChooser.choose(
            override = "com.example.gone",
            installed = setOf("com.sukisu.ultra"),
            order = order,
            labels = labels,
        )
        assertEquals("com.sukisu.ultra", c.pkg)
        assertTrue(c.auto)
        assertEquals(ManagerChooser.REASON_ONLY, c.reason)
    }

    @Test
    fun overrideUnknownButInstalledIsRespected() {
        val c = ManagerChooser.choose(
            override = "com.example.other",
            installed = setOf("com.sukisu.ultra", "com.example.other"),
            order = order,
            labels = labels,
        )
        assertEquals("com.example.other", c.pkg)
        assertEquals("com.example.other", c.label)
        assertEquals(ManagerChooser.REASON_MANUAL_UNKNOWN, c.reason)
        assertFalse(c.auto)
    }

    @Test
    fun singleInstalledIsAuto() {
        val c = ManagerChooser.choose(null, setOf("io.milksu.manager"), order, labels)
        assertEquals("io.milksu.manager", c.pkg)
        assertTrue(c.auto)
        assertEquals("MilkSU", c.summary)
    }

    @Test
    fun multiInstalledPicksOrderHeadAndSaysSo() {
        val c = ManagerChooser.choose(
            null,
            setOf("me.weishu.kernelsu", "io.milksu.manager", "com.sukisu.ultra"),
            order,
            labels,
        )
        assertEquals("com.sukisu.ultra", c.pkg)
        assertEquals(3, c.installed.size)
        // 顺序必须按内置表，不按集合迭代顺序
        assertEquals(listOf("com.sukisu.ultra", "io.milksu.manager", "me.weishu.kernelsu"), c.installed)
        assertTrue(c.reason.contains("共 3 个已装"))
        assertTrue(c.summary.contains("共 3 个已装"))
    }

    @Test
    fun nothingInstalled() {
        val c = ManagerChooser.choose(null, emptySet(), order, labels)
        assertNull(c.pkg)
        assertTrue(c.installed.isEmpty())
        assertEquals(ManagerChooser.REASON_NONE, c.reason)
        assertEquals("未检测到 · 点这里手动选择", c.summary)
    }

    @Test
    fun blankOverrideIgnored() {
        val c = ManagerChooser.choose("  ", setOf("com.sukisu.ultra"), order, labels)
        assertEquals("com.sukisu.ultra", c.pkg)
        assertTrue(c.auto)
    }

    @Test
    fun manualLabelFallsBackToPackage() {
        val c = ManagerChooser.choose(
            "com.example.other",
            setOf("com.example.other"),
            order,
            labels,
        )
        assertEquals("com.example.other", c.label)
        assertTrue(c.summary.startsWith("手动 · "))
    }

    /* ---------------- 53361 链的管理器家族（9.532 起不止 SukiSU） ---------------- */

    private val ekLabels = linkedMapOf(
        "com.sukisu.nova" to "SukiSU Nova",
        "com.sukisu.ultra" to "SukiSU",
        "com.kowx712.supermanager" to "KowSU",
        "io.milksu.manager" to "MilkSU",
    )

    @Test
    fun ek53361IncludesKowsu() {
        assertEquals(
            listOf("com.sukisu.nova", "com.sukisu.ultra", "com.kowx712.supermanager"),
            ManagerChooser.EK53361_MANAGERS,
        )
    }

    @Test
    fun ek53361AutoPrefersNovaWhenAllInstalled() {
        val c = ManagerChooser.forEk53361(
            installed = setOf("com.sukisu.nova", "com.sukisu.ultra", "com.kowx712.supermanager"),
            order = ekLabels.keys.toList(),
            labels = ekLabels,
        )!!
        assertEquals("com.sukisu.nova", c.pkg)
        assertTrue(c.auto)
        assertEquals(3, c.installed.size)
        assertTrue(c.reason.contains("3 个可用"))
    }

    @Test
    fun ek53361ManualKowsuWins() {
        val c = ManagerChooser.forEk53361(
            installed = setOf("com.sukisu.nova", "com.kowx712.supermanager"),
            order = ekLabels.keys.toList(),
            labels = ekLabels,
            override = "com.kowx712.supermanager",
        )!!
        assertEquals("com.kowx712.supermanager", c.pkg)
        assertEquals("KowSU", c.label)
        assertFalse(c.auto)
        assertTrue(c.summary.startsWith("手动 · "))
        assertTrue(c.reason.contains("KowSU"))
    }

    @Test
    fun ek53361ManualOutsideFamilyFallsBackToAuto() {
        // 手选了 MilkSU 也不算数：它装活也接管不了，仍按家族里第一个跑
        val c = ManagerChooser.forEk53361(
            installed = setOf("com.sukisu.ultra", "io.milksu.manager"),
            order = ekLabels.keys.toList(),
            labels = ekLabels,
            override = "io.milksu.manager",
        )!!
        assertEquals("com.sukisu.ultra", c.pkg)
        assertTrue(c.auto)
        assertEquals(listOf("com.sukisu.ultra"), c.installed)
    }

    @Test
    fun ek53361KowsuOnly() {
        val c = ManagerChooser.forEk53361(
            installed = setOf("com.kowx712.supermanager"),
            order = ekLabels.keys.toList(),
            labels = ekLabels,
        )!!
        assertEquals("com.kowx712.supermanager", c.pkg)
        assertEquals("KowSU", c.summary)
    }

    @Test
    fun ek53361NoneInstalled() {
        assertNull(
            ManagerChooser.forEk53361(
                installed = setOf("io.milksu.manager"),
                order = ekLabels.keys.toList(),
                labels = ekLabels,
            ),
        )
    }

    /* ---------------- 99491 tracefs raw 链：只允许官方 KernelSU 管理器 ---------------- */

    @Test
    fun tracefsRawOnlyOfficialKernelSu() {
        assertEquals(listOf("me.weishu.kernelsu"), ManagerChooser.TRACEFSRAW_MANAGERS)
        val c = ManagerChooser.forTracefsRaw(
            installed = setOf(
                "com.sukisu.ultra", "io.milksu.manager", "com.kowx712.supermanager",
                "me.weishu.kernelsu", "com.example.other",
            ),
            labels = labels + ("com.example.other" to "Other"),
            override = "com.sukisu.ultra",
        )
        assertEquals("me.weishu.kernelsu", c.pkg)
        assertEquals("KernelSU", c.label)
        assertTrue(c.auto)
        assertEquals(listOf("me.weishu.kernelsu"), c.installed)
        assertEquals("KernelSU", c.summary)
        assertTrue(c.reason.contains("限定 KernelSU"))
    }

    @Test
    fun tracefsRawNoneWhenOnlyOtherManagersInstalled() {
        val c = ManagerChooser.forTracefsRaw(
            installed = setOf("com.sukisu.ultra", "io.milksu.manager", "com.example.other"),
            labels = labels,
            override = "io.milksu.manager",
        )
        assertNull(c.pkg)
        assertTrue(c.auto)
        assertTrue(c.installed.isEmpty())
        assertEquals("未检测到 · 点这里手动选择", c.summary)
        assertTrue(c.reason.contains("未安装"))
    }

    @Test
    fun tracefsRawAcceptsExplicitOfficialKernelSu() {
        val c = ManagerChooser.forTracefsRaw(
            installed = setOf("me.weishu.kernelsu", "com.sukisu.ultra"),
            labels = labels,
            override = "me.weishu.kernelsu",
        )
        assertEquals("me.weishu.kernelsu", c.pkg)
        assertFalse(c.auto)
        assertEquals("手动 · KernelSU", c.summary)
        assertTrue(c.reason.contains("手动指定 KernelSU"))
    }
}
