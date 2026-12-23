package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Ek98260CalibrationTest {
    private val base = 0xffffffc008000000UL
    private val code = ByteArray(0x4000)

    private fun put(rel: Int, w: Long) {
        for (i in 0 until 4) code[rel + i] = ((w ushr (8 * i)) and 0xff).toByte()
    }
    private fun adrp(pc: Int, rd: Int, targetPage: Long) {
        val pages = ((targetPage - (pc.toLong() and -4096L)) shr 12)
        val imm = pages and 0x1fffffL
        val w = 0x90000000L or ((imm and 3) shl 29) or (((imm shr 2) and 0x7ffff) shl 5) or rd.toLong()
        put(pc, w)
    }
    private fun add(pc: Int, rd: Int, rn: Int, imm: Int) {
        put(pc, 0x91000000L or (imm.toLong() shl 10) or (rn.toLong() shl 5) or rd.toLong())
    }
    private fun ldr(pc: Int, rt: Int, rn: Int, imm: Int) {
        put(pc, 0xf9400000L or ((imm.toLong() shr 3) shl 10) or (rn.toLong() shl 5) or rt.toLong())
    }
    private fun bl(pc: Int, target: Int) {
        val imm26 = ((target - pc).toLong() shr 2) and 0x3ffffffL
        put(pc, 0x94000000L or imm26)
    }

    private fun leaf(start: Int, page: Long, addImm: Int, ldrImm: Int, alloc: Int) {
        adrp(start, 0, page)
        add(start + 4, 1, 0, addImm)
        ldr(start + 8, 2, 1, ldrImm)
        bl(start + 12, alloc)
    }

    private fun synthetic(): Pair<Btf, MutableMap<String, Long>> {
        val syms = linkedMapOf<String, Long>()
        fun s(n: String, rel: Long) { syms[n] = (base + rel.toULong()).toLong() }
        s("do_timer_create", 0x1000)
        s("copy_process", 0x1100)
        s("kmem_cache_alloc", 0x2000)
        s("kmem_cache_alloc_noprof", 0x2020)
        s("kmem_cache_alloc_node_noprof", 0x2040)
        s("kmem_cache_alloc_node", 0x2060)
        s("posix_timers_cache", 0x300018)
        s("task_struct_cachep", 0x300048)
        val data = listOf("selinux_state", "panic_on_warn", "root_user", "init_user_ns", "init_ucounts", "init_groups")
        data.forEachIndexed { i, n -> s(n, 0x500000L + i * 0x100L) }
        leaf(0x1000, 0x300000, 0x10, 8, 0x2000)
        leaf(0x1100, 0x300000, 0x40, 8, 0x2040)
        put(0x2000, 0xd503201fL); put(0x2040, 0xd503201fL)
        val btf = Btf.parse(javaClass.classLoader!!.getResourceAsStream("vmlinux.btf")!!.readBytes())
        return btf to syms
    }

    @Test fun decoderTracksConstructionExactly() {
        val alloc = setOf(0x2000UL)
        leaf(0x1000, 0x300000, 0x10, 8, 0x2000)
        assertEquals(0x1010UL, Ek98260Arm64.findCacheAllocSite(code, 0x1000UL, 0x1000UL, 0x300018UL, alloc))
        assertNull(Ek98260Arm64.findCacheAllocSite(code, 0x1000UL, 0x1000UL, 0x300019UL, alloc))
        assertNull(Ek98260Arm64.findCacheAllocSite(code, 0x1000UL, 0x1000UL, 0x300018UL, setOf(0x2040UL)))
        put(0x1010, 0xd503201fL)
        assertEquals(0x1010UL, Ek98260Arm64.findCacheAllocSite(code, 0x1000UL, 0x1000UL, 0x300018UL, alloc))
        put(0x100c, 0xd503201fL)
        assertNull(Ek98260Arm64.findCacheAllocSite(code, 0x1000UL, 0x1000UL, 0x300018UL, alloc))
    }

    @Test fun deriveProducesValidReusableProfile() {
        val (btf, syms) = synthetic()
        val rel = "6.1.157-android14-11-gabcdef123456"
        val got = Ek98260Calibrator.derive(rel, code, base.toLong(), syms, btf)
        assertTrue(got.reason ?: "", got.ok)
        val p = got.profile!!
        assertTrue(Ek98260Profiles.validText(p, rel))
        val v = Ek98260Profiles.parse(p.toByteArray())!!
        assertEquals("0x" + (base + 0x1010UL).toString(16), v["static_timer_site"])
        assertEquals("0x1010", v["timer_site_low21"])
        assertEquals("0x1110", v["copy_process_low21"])
        assertEquals("0x" + btf.sizeOf("cred")!!.toString(16), v["cred_req"])
        assertEquals("0xc0", v["cred_alloc"])
        assertEquals("0x8", v["cred_uid_off"])
        assertEquals("0x8", v["selinux_cred_off"])
        assertEquals("0x16c0", v["task_alloc_max"])
        assertEquals(btf.memberOffset("task_struct", "cred")!!.toLong(), v["off_task_cred"]!!.removePrefix("0x").toLong(16))
    }

    @Test fun missingSymbolOrImageIsRejected() {
        val (btf, syms) = synthetic()
        val copy = HashMap(syms); copy.remove("copy_process"); copy.remove("dup_task_struct")
        assertFalse(Ek98260Calibrator.derive("6.1.157-x", code, base.toLong(), copy, btf).ok)
        val copy2 = HashMap(syms); copy2.remove("posix_timers_cache")
        assertFalse(Ek98260Calibrator.derive("6.1.157-x", code, base.toLong(), copy2, btf).ok)
        assertFalse(Ek98260Calibrator.derive("6.1.157-x", ByteArray(0), base.toLong(), syms, btf).ok)
    }

    @Test fun profileStoreLocalEditsOverrideBundledAndAreAtomic() {
        val root = java.nio.file.Files.createTempDirectory("ek98260-test").toFile()
        try {
            val dir = File(root, "local"); val bundled = File(root, "bundled"); bundled.mkdirs()
            val rel = "6.1.157-android14-11-gabcdef123456"
            val (btf, syms) = synthetic()
            val p = Ek98260Calibrator.derive(rel, code, base.toLong(), syms, btf).profile!!
            File(bundled, Ek98260Profiles.assetName(rel)).writeText(p)
            fun read(name: String) = runCatching { File(bundled, name).readBytes() }.getOrNull()
            assertEquals(p, Ek98260Profiles.loadFrom(dir, ::read, rel)?.decodeToString())
            val edited = p.replace("cred_alloc=0xc0", "cred_alloc=0x10")
            assertFalse(Ek98260Profiles.saveTo(dir, rel, edited))
            assertTrue(Ek98260Profiles.saveTo(dir, rel, p))
            assertEquals(p, Ek98260Profiles.loadFrom(dir, ::read, rel)?.decodeToString())
            File(dir, Ek98260Profiles.assetName(rel)).writeText("garbage")
            assertEquals(p, Ek98260Profiles.loadFrom(dir, ::read, rel)?.decodeToString())
            assertNull(Ek98260Profiles.loadFrom(dir, ::read, "6.1.157-other"))
            assertFalse(File(dir, Ek98260Profiles.assetName(rel) + ".tmp").exists())
        } finally { root.deleteRecursively() }
    }

    @Test fun malformedDuplicateAndOutOfRangeProfilesFailClosed() {
        val (btf, syms) = synthetic()
        val p = Ek98260Calibrator.derive("6.1.157-x", code, base.toLong(), syms, btf).profile!!
        assertFalse(Ek98260Profiles.validText(p, "6.1.157-y"))
        assertFalse(Ek98260Profiles.validText(p + "root_user=0x1\n", "6.1.157-x"))
        assertFalse(Ek98260Profiles.validText(p.replace("timer_site_low21=0x1010", "timer_site_low21=0x1011"), "6.1.157-x"))
        assertFalse(Ek98260Profiles.validText(p.replace("cred_uid_off=0x8", "cred_uid_off=0xc"), "6.1.157-x"))
        assertFalse(Ek98260Profiles.validText("", "6.1.157-x"))
        assertEquals("0x1010", Ek98260Profiles.parse(p.toByteArray())!!["timer_site_low21"])
    }
}
