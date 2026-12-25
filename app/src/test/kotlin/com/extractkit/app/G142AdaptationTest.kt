package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 9.652: g142ddad31e60 static adaptation across 99235, 53361/KASLR and 98260 config. */
class G142AdaptationTest {
    private val release = "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k"
    private val token = "g142ddad31e60"
    private val assets = File("src/main/assets")

    private fun readProfile(relative: String): Map<String, String> {
        val f = File(assets, relative)
        assertTrue("missing asset ${f.path}", f.isFile)
        return f.readLines().filter { it.isNotBlank() && !it.trimStart().startsWith("#") }
            .associate { line ->
                val at = line.indexOf('=')
                assertTrue("bad profile line: $line", at > 0)
                line.substring(0, at) to line.substring(at + 1)
            }
    }

    @Test fun profilesAreRegisteredAndCarryTheirOwnMeasurements() {
        val a = Ek99235Table.forKernel(release)
        assertNotNull(a)
        assertEquals(token, a!!.token)
        assertEquals(Ek99235Table.Support.VERIFIED, a.support)
        val p992 = readProfile(a.let(Ek99235Table::assetPath))
        assertEquals(release, p992["release"])
        assertEquals(token, p992["token"])
        val links = mapOf(
            "trace_event_reg" to "0xffffffc08057ba20",
            "global_trace" to "0xffffffc0826040e0",
            "named_triggers" to "0xffffffc0826061f8",
            "trigger_hist_cmd" to "0xffffffc082606710",
            "init_task" to "0xffffffc08255dac0",
            "ok_to_free_tracepoints" to "0xffffffc0827c0e24",
            "selinux_state" to "0xffffffc0827e7a60",
        )
        links.forEach { (k, v) -> assertEquals("99235 $k", v, p992[k]) }
        assertEquals(68, p992.size) // release + token + 7 links + 57 required layout fields + optional fef_len
        val layout = mapOf(
            "task_cred" to "0x900", "task_real_cred" to "0x8f8", "task_tasks" to "0x638", "task_pid" to "0x708",
            "cred_security" to "0x80", "cred_user" to "0x88", "cred_user_ns" to "0x90",
            "cred_ucounts" to "0x98", "cred_group" to "0xa0",
            "cred_cap_inh" to "0x30", "cred_cap_perm" to "0x38", "cred_cap_eff" to "0x40",
            "cred_cap_bset" to "0x48", "cred_cap_amb" to "0x50",
            "tef_call" to "0x10", "tef_tr" to "0x28", "tef_triggers" to "0x38",
            "evd_list" to "0x40", "evd_priv" to "0x30", "evd_cmdops" to "0x18",
            "evd_named" to "0x58", "evd_name" to "0x50", "htd_file" to "0xe0",
            "tec_class" to "0x10", "tclass_system" to "0x0", "cred_off" to "0x400",
        )
        layout.forEach { (k, v) -> assertEquals("g142 BTF $k", v, p992[k]) }

        val b = Ek53361Table.forKernel(release)
        assertNotNull(b)
        assertEquals(token, b!!.token)
        assertFalse(b.tested)
        assertEquals(null, b.bindMiss) // no 6.12 manager module binding was measured
        val p533 = readProfile(Ek53361Table.assetPath(b))
        val expected = mapOf(
            "release" to release, "token" to token,
            "worker_cfi_link" to "0xffffffc080ea55a4", "worker_cfi_link_alt" to "0x0",
            "selinux_link" to "0xffffffc0827e7a60",
            "cred_alloc_link" to "0xffffffc0801935e4", "cred_site_low21" to "0",
            "skbdata_link" to "0xffffffc080143398", "skbdata_site_low21" to "0x0",
            "cred_req" to "184", "cred_uid_off" to "0x28", "cred_fsuid_off" to "0x34", "cred_caps_off" to "0x44",
            "target_link" to "0xffffffc082633dec",
            "uhid_waitq_off" to "0x1178", "uhid_input_data_off" to "0x56",
            "uhid_read_base_off" to "0x58", "uhid_worker_off" to "0x2400",
            "skb_data_off" to "0xe0", "skb_head_off" to "0xd8", "skb_users_off" to "0xec",
            "llpatch_enabled" to "1",
            "sig_enforce_link" to "0xffffffc0827bdf98",
            "do_ni_syscall_link" to "0xffffffc0803c06c4",
        )
        assertEquals(expected, p533)
    }

    @Test fun fullConfigUsesOwnSymbolsMeasurementsAndSevenSchedulingAnchors() {
        val p = ConfigGen.profileFor(release)
        assertNotNull(p)
        assertFalse(p!!.name.contains("offsets-only"))
        assertEquals(release, p.release)
        val anchors = listOf(
            0xFFFFFFC0800D995CuL.toLong(), // pick_next_task_fair
            0xFFFFFFC08126F1B8uL.toLong(), // __schedule
            0xFFFFFFC08012F470uL.toLong(), // finish_task_switch
            0xFFFFFFC080117EA8uL.toLong(), // try_to_wake_up
            0xFFFFFFC080207BC8uL.toLong(), // worker_thread
            0xFFFFFFC08018D6F4uL.toLong(), // rcu_gp_kthread
            0xFFFFFFC080191D9CuL.toLong(), // wake_up_new_task
        )
        assertEquals(anchors, p.schedAnchors)
        assertEquals(anchors, ConfigGen.schedAnchorsFor(p.symbols))
        assertEquals(0xFFFFFFC08051A86CuL.toLong(), p.symbols["do_timer_create"])
        assertEquals(0xFFFFFFC08254AFE0uL.toLong(), p.symbols["panic_on_warn"])
        assertEquals(0x1935E4, p.measured.credSiteLow21)
        assertEquals(0x1F06E0, p.measured.taskAllocLow21)
        assertEquals(0xAC, p.measured.timerSiteOffset)
        assertEquals(0x1440, p.measured.taskAllocBytes)
        assertEquals(0xB8, p.measured.credReq)
        assertEquals(0xC0, p.measured.credAlloc)
        assertEquals(0x100, p.offsets.itimerSize)
        assertEquals(0xB8, p.offsets.credSize)
        assertEquals(0x900, p.offsets.taskCred)
        assertEquals(0x910, p.offsets.taskComm)
        val cfg = ConfigGen.cfgBytesFor(p)
        assertNotNull(cfg)
        assertEquals(556, cfg!!.size)
        assertEquals("EXKCFG01", String(cfg, 0, 8, Charsets.US_ASCII))
    }
}
