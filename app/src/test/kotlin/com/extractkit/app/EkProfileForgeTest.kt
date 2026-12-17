package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 9.538/9.623：统一锻造器纯函数单测（不依赖 Android Context）。 */
class EkProfileForgeTest {

    private val KERNEL = "6.1.157-android14-11-g8ad5c88ab453"

    /** 真实的 6.1.157 (g8ad5) BTF 布局：全部结构字段 + stride + cred 身份槽 + payload cred 槽；fef_len 可选。 */
    private fun layout(): Map<String, String> = mapOf(
        "task_cred" to "0x838", "task_real_cred" to "0x830", "task_tasks" to "0x550", "task_pid" to "0x630",
        "cred_security" to "0x78", "cred_user" to "0x80", "cred_user_ns" to "0x88", "cred_ucounts" to "0x90",
        "cred_group" to "0x98", "cred_cap_inh" to "0x28", "cred_cap_perm" to "0x30", "cred_cap_eff" to "0x38",
        "cred_cap_bset" to "0x40", "cred_cap_amb" to "0x48",
        "cred_usage" to "0x0", "cred_uid" to "0x4", "cred_gid" to "0x8", "cred_suid" to "0xc",
        "cred_sgid" to "0x10", "cred_euid" to "0x14", "cred_egid" to "0x18", "cred_fsuid" to "0x1c", "cred_fsgid" to "0x20",
        "tef_call" to "0x10", "tef_tr" to "0x28", "tef_triggers" to "0x38",
        "evd_list" to "0x40", "evd_priv" to "0x30", "evd_cmdops" to "0x18", "evd_named" to "0x58", "evd_name" to "0x50",
        "htd_file" to "0xe0", "tec_class" to "0x10", "tclass_system" to "0x0", "cred_off" to "0x400",
        "tef_flags" to "0x48", "tef_sm_ref" to "0x50", "tef_tm_ref" to "0x54",
        "tec_tp" to "0x18", "tec_flags" to "0x70",
        "tclass_probe" to "0x8", "tclass_reg" to "0x18", "tclass_fields" to "0x30",
        "fef_link" to "0x0", "fef_name" to "0x10", "fef_type" to "0x18", "fef_filter_type" to "0x20",
        "fef_offset" to "0x24", "fef_size" to "0x28", "fef_is_signed" to "0x2c", "fef_len" to "0x30",
        "tp_name" to "0x0", "tp_static_call_key" to "0x18", "tp_iterator" to "0x28", "tp_funcs" to "0x40",
        "tpf_func" to "0x0", "tpf_data" to "0x8", "tpf_prio" to "0x10", "tpf_stride" to "0x18",
    )

    @Test
    fun forge99235TextFillsSevenExactLinksAndStructure() {
        val syms = listOf(
            "trace_event_reg 0xffffffc0081ad4d4",
            "global_trace 0xffffffc00a467b68",
            "named_triggers 0xffffffc00a469e10",
            "trigger_hist_cmd 0xffffffc00a46a328",
            "init_task 0xffffffc00a0bf6c0",
            "ok_to_free_tracepoints 0xffffffc00a6d39a4",
            "selinux_state 0xffffffc00a6fde40",
        ).joinToString("\n").toByteArray(Charsets.UTF_8)
        val text = EkProfileForge.forge99235Text(KERNEL, syms, layout())!!
        assertTrue(text.contains("release=" + KERNEL))
        assertTrue(text.contains("token=g8ad5c88ab453"))
        assertTrue(text.contains("trace_event_reg=0xffffffc0081ad4d4"))
        assertTrue(text.contains("selinux_state=0xffffffc00a6fde40"))
        assertTrue(text.contains("task_cred=0x838"))
        assertTrue(text.contains("cred_cap_amb=0x48"))
        assertTrue(text.contains("cred_off=0x400"))
        assertEquals(66, text.lines().count { it.matches(Regex("[a-z_]+=0x[0-9a-f]+")) })
        // 5.15 无 fef_len 成员：省略仍可生成；有该键但值非法则拒绝。
        assertEquals(65, EkProfileForge.forge99235Text(KERNEL, syms, layout() - "fef_len")!!.lines().count { it.matches(Regex("[a-z_]+=0x[0-9a-f]+")) })
        assertNull(EkProfileForge.forge99235Text(KERNEL, syms, layout() + ("fef_len" to "30")))
    }

    @Test
    fun forge99235TextRejectsMissingLink() {
        val syms = "trace_event_reg 0xffffffc0081ad4d4".toByteArray(Charsets.UTF_8)
        assertNull(EkProfileForge.forge99235Text(KERNEL, syms, layout()))
    }

    @Test
    fun forge99235TextRejectsMissingOrPartialLayout() {
        val syms = listOf(
            "trace_event_reg 0xffffffc0081ad4d4", "global_trace 0xffffffc00a467b68",
            "named_triggers 0xffffffc00a469e10", "trigger_hist_cmd 0xffffffc00a46a328",
            "init_task 0xffffffc00a0bf6c0", "ok_to_free_tracepoints 0xffffffc00a6d39a4",
            "selinux_state 0xffffffc00a6fde40",
        ).joinToString("\n").toByteArray(Charsets.UTF_8)
        assertNull(EkProfileForge.forge99235Text(KERNEL, syms))
        assertNull(EkProfileForge.forge99235Text(KERNEL, syms, layout() - "task_cred"))
        assertNull(EkProfileForge.forge99235Text(KERNEL, syms, layout() + ("cred_cap_perm" to "838")))
    }

    @Test
    fun structure99235RefusesIncompleteBtf() {
        val fixture = javaClass.classLoader!!.getResourceAsStream("vmlinux.btf")!!.readBytes()
        // 精简夹具没有 trace_event_* 等类型，必须拒绝而不是补默认值。
        assertNull(EkProfileForge.structure99235(Btf.parse(fixture)))
        assertEquals(58, EkProfileForge.KEYS_99235_STRUCT.size)
    }

    @Test
    fun structure99235ParsesRealG17aaaBtfAndMatchesCalibratedOffsets() {
        // 6.1.157 g17aaa 的完整 BTF 块；cred/task_struct 与 6.12 的 g142 默认布局不同。
        val fixture = javaClass.classLoader!!.getResourceAsStream("g17aaa32c57d4.btf")!!.readBytes()
        val parsed = EkProfileForge.structure99235(Btf.parse(fixture))!!
        assertEquals(layout(), parsed)
        assertEquals("0x0", parsed["cred_usage"])
        assertEquals("0x4", parsed["cred_uid"])
        assertEquals("0x20", parsed["cred_fsgid"])
        assertTrue(parsed!!.containsKey("cred_cap_amb"))
        assertEquals("0x838", parsed["task_cred"])
        assertEquals("0x78", parsed["cred_security"])
        assertEquals("0x18", parsed["tpf_stride"])
        assertEquals("0x30", parsed["fef_len"])
    }

    @Test
    fun parseSymsHandlesAllThreeLineFormats() {
        val syms = listOf(
            "selinux_state 0x1000", "trace_event_reg 0x2000", "init_task 0x3000",
            "global_trace 0x4000", "named_triggers 0x5000", "trigger_hist_cmd 0x6000",
            "ok_to_free_tracepoints 0x7000",
        ).joinToString("\n").toByteArray(Charsets.UTF_8)
        val text = EkProfileForge.forge99235Text(KERNEL, syms, layout())!!
        assertTrue(text.contains("trace_event_reg=0x2000"))
        assertTrue(text.contains("init_task=0x3000"))
    }
}
