package com.extractkit.app

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 跨字段不变量（审查 G3-01 / G3-02 / G3-03）。
 *
 * 与 ConfigProfileTest 的区别：那边把期望值从同一批 Kotlin 字段重算一遍，写错的数据也能自证通过；
 * 这里只用「结构上必须成立」的关系去卡内置表，所以两组偏移数据被整体错标、或某一档误用了别的
 * 家族的 cred 尾部时，会直接红。
 *
 * 依据：struct cred 以 union { int usage; rcu_head } (16 B) 收尾，所以 credGroups + 24 必须恰好等于
 * credSize；各槽位必须严格递增；fake-cred 链（UID0 / 53361 / 99235）按这四个锚点写 root_user、
 * init_user_ns、init_ucounts、init_groups，所以它们必须彼此近邻且同页，间距在同家族内是常量。
 */
class ConfigInvariantsTest {

    private val builtins = ConfigGen.BUILTIN_PROFILES

    private fun hex(v: Int) = "0x" + Integer.toHexString(v)

    @Test
    fun builtinTableIsNotEmpty() {
        assertTrue("内置档数量异常：${builtins.size}", builtins.size >= 60)
    }

    @Test
    fun credTailMatchesCredSizeInEveryBuiltinProfile() {
        val bad = builtins.filter { it.offsets.credGroups + 24 != it.offsets.credSize }
            .map { "${it.name}: groups=${hex(it.offsets.credGroups)} size=${hex(it.offsets.credSize)}" }
        assertTrue("credGroups+24 必须等于 credSize：\n" + bad.joinToString("\n"), bad.isEmpty())
    }

    @Test
    fun credSlotsAreStrictlyIncreasing() {
        val bad = builtins.filter {
            val o = it.offsets
            !(o.credUid < o.credSecurity && o.credSecurity < o.credUser &&
                o.credUser < o.credUserNs && o.credUserNs < o.credUcounts &&
                o.credUcounts < o.credGroups && o.credGroups < o.credSize)
        }.map {
            val o = it.offsets
            "${it.name}: uid=${hex(o.credUid)} sec=${hex(o.credSecurity)} user=${hex(o.credUser)} " +
                "ns=${hex(o.credUserNs)} ucounts=${hex(o.credUcounts)} groups=${hex(o.credGroups)} size=${hex(o.credSize)}"
        }
        assertTrue("cred 槽位必须严格递增：\n" + bad.joinToString("\n"), bad.isEmpty())
    }

    @Test
    fun itimerGeometryIsPlausible() {
        // k_itimer 走 order-1（8 KiB）slab；不同 build 的 size 有 0x100/0x108/0x110/0x1c0 等多种，
        // 且 slab 允许尾部留白，所以这里只卡「size 合理 + 子字段都在 size 之内 + objects_per_slab 自洽」。
        val bad = mutableListOf<String>()
        for (p in builtins) {
            val o = p.offsets
            if (o.itimerSize !in 0x80..0x400) bad += "${p.name}: itimerSize=${hex(o.itimerSize)}"
            for ((lbl, v) in listOf(
                "node" to o.itimerNode,
                "head" to o.itimerHead,
                "elist" to o.itimerElist,
                "firing" to o.itimerFiring,
                "handling" to o.itimerHandling,
            )) {
                if (v < 0 || v + 8 > o.itimerSize) bad += "${p.name}: itimer $lbl=0x" + Integer.toHexString(v) + " 越出 size=" + hex(o.itimerSize)
            }
            val objs = p.measured.objectsPerSlab
            if (objs !in 1..64) bad += "${p.name}: objectsPerSlab=$objs"
            if (p.measured.ntimers <= 0 || p.measured.paddingSlabs < 0) bad += "${p.name}: ntimers/paddingSlabs 非法"
        }
        assertTrue("k_itimer 几何不可信：\n" + bad.joinToString("\n"), bad.isEmpty())
    }

    @Test
    fun sixTwelveAnchorPairsKeepTheAuditedDistance() {
        val family = builtins.filter { it.prefix.startsWith("6.12.") }
        assertTrue("6.12 内置档数量异常：${family.size}", family.size >= 15)
        val bad = mutableListOf<String>()
        for (p in family) {
            val root = p.symbols["root_user"] ?: continue
            val ns = p.symbols["init_user_ns"] ?: continue
            val ucounts = p.symbols["init_ucounts"] ?: continue
            val groups = p.symbols["init_groups"] ?: continue
            if (root - ns != 0x278L) bad += "${p.name}: root_user-init_user_ns=" + "0x" + java.lang.Long.toHexString(root - ns) + "（应为 0x278）"
            if (ucounts - groups != 0x4d0L) bad += "${p.name}: init_ucounts-init_groups=" + "0x" + java.lang.Long.toHexString(ucounts - groups) + "（应为 0x4d0）"
            if (java.lang.Math.abs(root - groups) > 0x8000L) bad += "${p.name}: 四锚点相距过远"
        }
        assertTrue("6.12 锚点间距异常：\n" + bad.joinToString("\n"), bad.isEmpty())
    }

    @Test
    fun anchorsStayNearTheTextStartInEveryProfile() {
        val bad = mutableListOf<String>()
        for (p in builtins) {
            val text = p.symbols["_text"] ?: continue
            val ns = p.symbols["init_user_ns"] ?: continue
            val root = p.symbols["root_user"] ?: continue
            for ((lbl, v) in listOf("init_user_ns" to ns, "root_user" to root)) {
                val d = v - text
                // 内核镜像内的数据段符号应当在 _text 之后、且不超过 256 MiB。
                if (d < 0 || d > 0x1000_0000L) bad += "${p.name}: ${lbl}-_text=0x" + java.lang.Long.toHexString(d)
            }
        }
        assertTrue("锚点与 _text 的距离不可信：\n" + bad.joinToString("\n"), bad.isEmpty())
    }
}
