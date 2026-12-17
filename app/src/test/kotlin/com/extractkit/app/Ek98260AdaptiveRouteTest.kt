package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * 9.655 CVE-2026-98260 6.12 adaptive candidate contract.
 *
 * Pins three things without claiming any on-device verification:
 *  1. the verified family assets keep their old bytes and old routing;
 *  2. the adaptive candidate is only selected for one exact release, and only when a cfg exists;
 *  3. the candidate ELF and the cfg bytes the app emits match the C startup/parse contract.
 */
class Ek98260AdaptiveRouteTest {
    private val adaptiveRelease = "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k"
    private val adaptiveSha = "1e1ada1cd8555ed7280d1044b7e54bcb5761fb5290a0e08248203bafacc2e2c2"
    private val migratedRelease = "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k"
    private val old66Sha = "29273996225875b603f2ac8e38f6e895eae8062b58e4657ff1396157e9f21444"
    private val old612Sha = "955f0941406f82654dc63e80603b61b711ebcfe7143c2735671c2e08e9942496"

    private fun assetsRoot(): File =
        listOf("src/main/assets", "app/src/main/assets").map { File(it) }.firstOrNull { it.isDirectory }
            ?: error("assets dir not found, cwd=" + File(".").absolutePath)

    private fun sha256(f: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
    }

    private fun assetBytes(p: Payload): ByteArray = File(assetsRoot(), p.asset).readBytes()
    private fun assetFile(p: Payload): File = File(assetsRoot(), p.asset)

    // ------------------------------------------------------------------
    // 1) verified assets untouched
    // ------------------------------------------------------------------

    @Test fun oldFamilyAssetsAndCatalogBytesUnchanged() {
        val p66 = Payloads.FAM.getValue("6.6")
        val p612 = Payloads.FAM.getValue("6.12")
        assertEquals("ek98260-6.6", p66.name)
        assertEquals("ek98260-6.12", p612.name)
        assertEquals(old66Sha, p66.sha256)
        assertEquals(old612Sha, p612.sha256)
        assertEquals(old66Sha, sha256(assetFile(p66)))
        assertEquals(old612Sha, sha256(assetFile(p612)))
        assertEquals(setOf("6.6", "6.12"), Payloads.FAM.keys)
    }

    @Test fun adaptiveAssetMatchesCatalogAndChecksumRows() {
        val p = Payloads.ADAPTIVE_612
        assertEquals("ek98260-6.12-adaptive", p.name)
        assertEquals("payload/fam/ek98260-6.12-adaptive", p.asset)
        assertEquals(adaptiveSha, p.sha256)
        assertFalse("candidate must never shadow the verified 6.12 asset", p.asset == Payloads.FAM.getValue("6.12").asset)
        val f = assetFile(p)
        assertTrue(f.path, f.isFile)
        assertEquals(127408L, f.length())
        assertEquals(adaptiveSha, sha256(f))
        for (sums in listOf(File(assetsRoot(), "SHA256SUMS.txt"), File(assetsRoot(), "payload/SHA256SUMS.txt"))) {
            val lines = sums.readLines()
            assertTrue(sums.path, lines.contains(adaptiveSha + "  payload/fam/ek98260-6.12-adaptive"))
            assertTrue(sums.path, lines.contains(old612Sha + "  payload/fam/ek98260-6.12"))
            assertTrue(sums.path, lines.contains(old66Sha + "  payload/fam/ek98260-6.6"))
        }
    }

    // ------------------------------------------------------------------
    // 2) routing isolation
    // ------------------------------------------------------------------

    @Test fun oldWhitelistedReleasesAlwaysTakeOld612RegardlessOfCfg() {
        assertEquals(3, Payloads.FAM_612_RELEASES.size)
        assertFalse(adaptiveRelease in Payloads.FAM_612_RELEASES)
        assertFalse(migratedRelease in Payloads.FAM_612_RELEASES)
        for (r in Payloads.FAM_612_RELEASES) {
            for (hasCfg in listOf(true, false)) {
                val picked = Payloads.uidChain("6.12", r, hasCfg)
                assertEquals(r, "ek98260-6.12", picked.name)
                assertEquals(r, old612Sha, picked.sha256)
                assertEquals(r, Payloads.FAM.getValue("6.12"), picked)
            }
            assertEquals(r, null, Payloads.adaptive612("6.12", r))
        }
    }

    @Test fun adaptiveOnlyForExactNewReleasesWithCfg() {
        for (release in listOf(adaptiveRelease, migratedRelease)) {
            val picked = Payloads.uidChain("6.12", release, true)
            assertEquals("ek98260-6.12-adaptive", picked.name)
            assertEquals(adaptiveSha, picked.sha256)
            assertEquals(Payloads.ADAPTIVE_612, picked)

            // No cfg: the C side has no measured cfg to consume, so it falls back to the previous generic asset.
            assertEquals(Payloads.UID0, Payloads.uidChain("6.12", release, false))
            assertEquals("ek98260", Payloads.UID0.name)
        }

        // Exact full-string match only: no trimming, case folding, suffix stripping or prefix match.
        val negatives: List<String?> = listOf(
            adaptiveRelease.uppercase(),
            adaptiveRelease + " ",
            " " + adaptiveRelease,
            adaptiveRelease.removeSuffix("-4k"),
            "6.12.58-android16-6-g42fcf008ff5c",
            "6.12.58-android16-6",
            "6.12.58-other-g42fcf008ff5c-abogki504518581-4k",
            "6.12.58-android16-6-g142ddad31e61-abogki576095858-4k",
            "6.1.157-android16-6-g142ddad31e60-abogki576095858-4k",
            "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
            "",
            null,
        )
        for (r in negatives) {
            assertEquals("candidate must not route for " + r, Payloads.UID0, Payloads.uidChain("6.12", r, true))
            assertEquals("candidate must not route for " + r, null, Payloads.adaptive612("6.12", r))
        }

        // Wrong or missing family never routes to the candidate.
        assertEquals(null, Payloads.adaptive612("6.6", adaptiveRelease))
        assertEquals(null, Payloads.adaptive612("6.1", adaptiveRelease))
        assertEquals(null, Payloads.adaptive612("6.18", adaptiveRelease))
        assertEquals(null, Payloads.adaptive612(null, adaptiveRelease))

        // Other families keep their old behavior.
        val r66 = "6.6.118-android15-8-g0908354dac1b-ab16143355-4k"
        assertEquals("ek98260-6.6", Payloads.uidChain("6.6", r66, false).name)
        assertEquals("ek98260-6.6", Payloads.uidChain("6.6", r66, true).name)
        assertEquals(Payloads.UID0, Payloads.uidChain("6.1", "6.1.157-android14-11-geea2a15bc40e", true))
        assertEquals(Payloads.UID0, Payloads.uidChain("6.18", "6.18.21-android17-5-ge186062ea75f-abogki564062290-4k", true))
        assertEquals(Payloads.UID0, Payloads.uidChain(null, null, true))
    }

    // ------------------------------------------------------------------
    // 3) ELF contract of the NDK r30 clang candidate
    // ------------------------------------------------------------------

    private class Ph(val type: Long, val flags: Long, val off: Int, val vaddr: Long, val filesz: Long, val memsz: Long)

    @Test fun adaptiveBinaryIsAarch64PieWithAndroidLinkerContract() {
        val b = assetBytes(Payloads.ADAPTIVE_612)
        val bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(0x7F, b[0].toInt() and 0xFF)
        assertEquals('E'.code, b[1].toInt() and 0xFF)
        assertEquals('L'.code, b[2].toInt() and 0xFF)
        assertEquals('F'.code, b[3].toInt() and 0xFF)
        assertEquals("ELFCLASS64", 2, b[4].toInt())
        assertEquals("ELFDATA2LSB", 1, b[5].toInt())
        assertEquals("ET_DYN (PIE)", 3, bb.getShort(16).toInt() and 0xFFFF)
        assertEquals("EM_AARCH64", 183, bb.getShort(18).toInt() and 0xFFFF)
        val eEntry = bb.getLong(24)
        assertTrue("entry must be non-zero", eEntry != 0L)
        val phoff = bb.getLong(32).toInt()
        val phentsize = bb.getShort(54).toInt() and 0xFFFF
        val phnum = bb.getShort(56).toInt() and 0xFFFF
        assertTrue(phoff > 0 && phnum > 0 && phentsize == 56)
        val phs = (0 until phnum).map { i ->
            val p = phoff + i * phentsize
            Ph(
                bb.getInt(p).toLong() and 0xFFFFFFFFL,
                bb.getInt(p + 4).toLong() and 0xFFFFFFFFL,
                bb.getLong(p + 8).toInt(),
                bb.getLong(p + 16),
                bb.getLong(p + 32),
                bb.getLong(p + 40),
            )
        }
        val interp = phs.firstOrNull { it.type == 3L }
        assertNotNull("PT_INTERP", interp)
        val interpStr = String(b, interp!!.off, interp.filesz.toInt(), Charsets.US_ASCII).trimEnd { it.code == 0 }
        assertEquals("/system/bin/linker64", interpStr)

        val loads = phs.filter { it.type == 1L }
        assertTrue("at least one PT_LOAD", loads.size >= 2)
        val exec = loads.filter { (it.flags and 1L) != 0L }
        assertTrue("one executable PT_LOAD", exec.isNotEmpty())
        assertTrue("no RWX segment", loads.none { (it.flags and 7L) == 7L })
        assertTrue("exec segment is R+X only", exec.all { (it.flags and 7L) == 5L })
        assertTrue("one read-only PT_LOAD", loads.any { (it.flags and 4L) != 0L && (it.flags and 1L) == 0L && (it.flags and 2L) == 0L })
        assertTrue("one writable PT_LOAD", loads.any { (it.flags and 4L) != 0L && (it.flags and 2L) != 0L && (it.flags and 1L) == 0L })
        for (l in loads) {
            assertTrue("segment offsets/sizes consistent", l.filesz > 0L && l.memsz >= l.filesz && l.off >= 0 && l.off + l.filesz <= b.size.toLong())
        }
        // Non-PIE executables carry a fixed load bias; a PIE must expose at least one relative relocation container.
        val stack = phs.firstOrNull { it.type == 0x6474E551L }
        assertNotNull("PT_GNU_STACK", stack)
        assertEquals("GNU_STACK RW, non-executable", 6L, stack!!.flags and 7L)
        assertTrue("GNU_RELRO", phs.any { it.type == 0x6474E552L })

        val dyn = phs.firstOrNull { it.type == 2L }
        assertNotNull("PT_DYNAMIC", dyn)
        val entries = ArrayList<Pair<Long, Long>>()
        var q = dyn!!.off
        while (q + 16 <= b.size) {
            val tag = bb.getLong(q)
            if (tag == 0L) break
            entries.add(tag to bb.getLong(q + 8))
            q += 16
        }
        fun tagVal(t: Long): Long? = entries.firstOrNull { it.first == t }?.second
        fun vaddrToOff(v: Long): Int {
            val seg = loads.firstOrNull { v >= it.vaddr && v < it.vaddr + it.filesz }
            assertNotNull("vaddr 0x" + java.lang.Long.toHexString(v) + " maps to a PT_LOAD", seg)
            return (v - seg!!.vaddr + seg.off).toInt()
        }
        val strtab = vaddrToOff(tagVal(5L)!!)
        val needed = entries.filter { it.first == 1L }.map { e ->
            val o = strtab + e.second.toInt()
            var end = o
            while (end < b.size && b[end].toInt() != 0) end++
            String(b, o, end - o, Charsets.US_ASCII)
        }
        assertTrue("libc.so DT_NEEDED in " + needed, "libc.so" in needed)
        assertTrue("libdl.so DT_NEEDED in " + needed, "libdl.so" in needed)
        assertTrue("DF_BIND_NOW", ((tagVal(30L) ?: 0L) and 8L) != 0L)
        assertTrue("DF_1_PIE", ((tagVal(0x6FFFFFFBL) ?: 0L) and 0x08000000L) != 0L)
        assertNotNull("DT_ANDROID_RELR present", tagVal(0x6FFFE000L))
    }

    @Test fun adaptiveExportsMainAndEntrySymbols() {
        val b = assetBytes(Payloads.ADAPTIVE_612)
        val bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
        val shoff = bb.getLong(40).toInt()
        val shentsize = bb.getShort(58).toInt() and 0xFFFF
        val shnum = bb.getShort(60).toInt() and 0xFFFF
        assertTrue(shoff > 0 && shnum > 0 && shentsize == 64)
        var symTab = -1
        for (i in 0 until shnum) {
            val s = shoff + i * shentsize
            if (bb.getInt(s + 4) == 2) { symTab = s; break }
        }
        assertTrue("SHT_SYMTAB present", symTab >= 0)
        val symOff = bb.getLong(symTab + 24).toInt()
        val symSize = bb.getLong(symTab + 32).toInt()
        val symLink = bb.getInt(symTab + 40)
        val symEnt = bb.getLong(symTab + 56).toInt()
        assertEquals(24, symEnt)
        val strSh = shoff + symLink * shentsize
        val strOff = bb.getLong(strSh + 24).toInt()
        fun nameAt(off: Int): String {
            var e = off
            while (e < b.size && b[e].toInt() != 0) e++
            return String(b, off, e - off, Charsets.US_ASCII)
        }
        val found = HashMap<String, String>()
        var k = symOff
        val symEnd = symOff + symSize
        while (k + 24 <= symEnd) {
            val nameOff = bb.getInt(k)
            val info = b[k + 4].toInt() and 0xFF
            val shndx = bb.getShort(k + 6).toInt() and 0xFFFF
            val value = bb.getLong(k + 8)
            val size = bb.getLong(k + 16)
            if (nameOff > 0 && shndx != 0) {
                val nm = nameAt(strOff + nameOff)
                if (nm == "main" || nm == "cve98260_main" || nm == "cve98260_wait" || nm == "ko_patch_cli") {
                    found[nm] = (info shr 4).toString() + "/" + (info and 0xF).toString() + "/" + value.toString() + "/" + size.toString()
                }
            }
            k += 24
        }
        for (fn in listOf("main", "cve98260_main", "cve98260_wait", "ko_patch_cli")) {
            val v = found[fn]
            assertNotNull("symbol " + fn + " must be defined in .symtab", v)
            val parts = v!!.split("/")
            assertEquals(fn + " GLOBAL binding", "1", parts[0])
            assertEquals(fn + " STT_FUNC type", "2", parts[1])
            assertTrue(fn + " non-zero st_value", parts[2].toLong() != 0L)
            assertTrue(fn + " non-zero st_size", parts[3].toLong() > 0L)
        }
        // cve98260_main must be the library subcommand entry; main remains the PIE entry point.
        assertFalse(found.getValue("main").split("/")[2] == found.getValue("cve98260_main").split("/")[2])
    }

    @Test fun adaptiveCarriesStartupCheckWaitAndCfgMarkers() {
        val s = String(assetBytes(Payloads.ADAPTIVE_612), Charsets.ISO_8859_1)
        val markers = listOf(
            "[check] kernel=",
            "NOT-READY",
            "has no 98260 profile",
            "[check] no writable tracefs",
            "[check] page size is not 4096",
            "[+] ksu ready",
            "KSU_LOADED",
            "EXKCFG01",
            "EXKEXT01",
            "refusing defaults",
            "PATCHED=%d MISSING=%d VERMAGIC=%s",
            "ERR=read:",
            "ERR=track_throne:",
            "ERR=noenforce:",
            "ERR=symbols:",
            "ERR=vermagic:",
            "ERR=write:",
            "BSN-AN00 6.12.58",
            adaptiveRelease,
            "cve98260_main",
            "cve98260_wait",
        )
        for (m in markers) {
            assertTrue("candidate must carry marker: " + m, s.contains(m))
        }
    }

    // ------------------------------------------------------------------
    // 4) cfg bytes emitted by ConfigGen vs the C wire format in runtime_cfg.h
    // ------------------------------------------------------------------

    @Test fun adaptiveProfileCfgMatchesCWiphyContract() {
        val p = ConfigGen.PROFILES.firstOrNull { it.release == adaptiveRelease }
        assertNotNull("ConfigGen must carry the adaptive profile for " + adaptiveRelease, p)
        p!!
        assertTrue("release shares the ek_check 6.12.58- prefix", p.release.startsWith("6.12.58-android16-6-"))
        assertNotNull("profileFor(release) must resolve it exactly", ConfigGen.profileFor(adaptiveRelease))
        assertEquals(adaptiveRelease, ConfigGen.profileFor(adaptiveRelease)!!.release)

        val blob = ConfigGen.cfgBytesFor(p)
        assertNotNull("cfgBytesFor must emit a blob", blob)
        blob!!
        assertTrue("cfgBlobValid", ConfigGen.cfgBlobValid(blob))
        val bb = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals("EXKCFG01", String(blob, 0, 8, Charsets.US_ASCII))
        val count = bb.getInt(8)
        assertEquals(38, count)
        val m = p.measured
        val o = p.offsets
        val sym = p.symbols
        fun f(i: Int): Long = bb.getLong(12 + 8 * i)

        // Header gate from runtime_cfg.h load_device_cfg: size bounds and u64 field count.
        assertTrue("blob size in [448,1024]", blob.size >= 12 + count * 8 + 5 * 4 + 4 && blob.size <= 1024)
        val staticTimer = sym.getValue("do_timer_create") + m.timerSiteOffset
        assertEquals(staticTimer, f(0))
        assertEquals(staticTimer and 0x1FFFFF, f(1))
        assertEquals(sym.getValue("selinux_state"), f(2))
        assertEquals(sym.getValue("panic_on_warn"), f(3))
        assertEquals(sym.getValue("root_user"), f(4))
        assertEquals(sym.getValue("init_user_ns"), f(5))
        assertEquals(sym.getValue("init_ucounts"), f(6))
        assertEquals(sym.getValue("init_groups"), f(7))
        assertEquals(o.taskCred.toLong(), f(8))
        assertEquals(o.taskComm.toLong(), f(9))
        assertEquals(m.taskAllocLow21.toLong(), f(10))
        assertEquals(m.taskAllocBytes.toLong(), f(11))
        assertEquals(m.taskAllocBytes.toLong(), f(12))
        assertEquals(m.credReq.toLong(), f(13))
        assertEquals(m.credAlloc.toLong(), f(14))
        assertEquals(m.credSiteLow21.toLong(), f(15))
        assertEquals(o.itimerSize.toLong(), f(16))
        assertEquals(o.itimerNode.toLong(), f(17))
        assertEquals(o.itimerHead.toLong(), f(18))
        assertEquals(o.itimerElist.toLong(), f(19))
        assertEquals(o.itimerFiring.toLong(), f(20))
        assertEquals(o.itimerHandling.toLong(), f(21))
        assertEquals(o.itimerSize.toLong(), f(22))
        assertEquals(o.credUid.toLong(), f(23))
        assertEquals(o.credSecurity.toLong(), f(24))
        assertEquals(o.credUser.toLong(), f(25))
        assertEquals(o.credUserNs.toLong(), f(26))
        assertEquals(o.credUcounts.toLong(), f(27))
        assertEquals(o.credGroups.toLong(), f(28))
        assertEquals(m.credBlobOff.toLong(), f(29))
        assertEquals(m.selinuxBlobOff.toLong(), f(30))
        assertEquals(m.selinuxSidKernel.toLong(), f(31))
        assertEquals(0x1FFFFFFFFFFL, f(32))
        assertEquals(m.ntimers.toLong(), f(33))
        assertEquals(m.victimIdx.toLong(), f(34))
        assertEquals((m.paddingSlabs * m.objectsPerSlab).toLong(), f(35))
        assertEquals(m.lockers.toLong(), f(36))
        assertEquals(m.vmaCount.toLong(), f(37))

        // ev[5] follows the 38 u64 fields.
        val evBase = 12 + count * 8
        assertEquals(m.evCacheAlloc.toLong(), bb.getInt(evBase).toLong() and 0xFFFFFFFFL)
        assertEquals(m.evCacheFree.toLong(), bb.getInt(evBase + 4).toLong() and 0xFFFFFFFFL)
        assertEquals(m.evPageFree.toLong(), bb.getInt(evBase + 8).toLong() and 0xFFFFFFFFL)
        assertEquals(m.evPageAlloc.toLong(), bb.getInt(evBase + 12).toLong() and 0xFFFFFFFFL)
        assertEquals(m.evPcpuDrain.toLong(), bb.getInt(evBase + 16).toLong() and 0xFFFFFFFFL)

        // anchors
        val anchorCount = bb.getInt(evBase + 20)
        assertTrue("anchor_count <= 8", anchorCount in 0..8)
        assertEquals(p.schedAnchors.size, anchorCount)
        val extStart = evBase + 20 + 4 + anchorCount * 8
        assertEquals("EXKEXT01", String(blob, extStart, 8, Charsets.US_ASCII))
        assertEquals(18, bb.getInt(extStart + 8))
        assertEquals(0, bb.getInt(extStart + 12))
        val extBase = extStart + 16
        // runtime_cfg.h: (p - buf) + 16 + 18*8 == n, i.e. the blob must end exactly after ext[17].
        assertEquals((extBase + 18 * 8).toLong(), blob.size.toLong())
        fun e(i: Int): Long = bb.getLong(extBase + 8 * i)
        assertEquals(m.credCapInheritableOff.toLong(), e(0))
        assertEquals(m.credCapEffectiveOff.toLong(), e(1))
        assertEquals(m.credCapStride.toLong(), e(2))
        assertEquals(m.timerRbRightRel.toLong(), e(3))
        assertEquals(m.timerRbLeftRel.toLong(), e(4))
        assertEquals(m.selinuxOsidOff.toLong(), e(5))
        assertEquals(m.selinuxSidOff.toLong(), e(6))
        assertEquals(m.selinuxEnforcingBias.toLong(), e(7))
        assertEquals(m.traceKmemSiteOff.toLong(), e(8))
        assertEquals(m.traceKmemPtrOff.toLong(), e(9))
        assertEquals(m.traceKmemReqOff.toLong(), e(10))
        assertEquals(m.traceKmemAllocOff.toLong(), e(11))
        assertEquals(m.tracePagePfnOff.toLong(), e(12))
        assertEquals(m.tracePageOrderOff.toLong(), e(13))
        assertEquals(m.tracePageGfpOff.toLong(), e(14))
        assertEquals(m.tracePageMigratetypeOff.toLong(), e(15))
        assertEquals(m.timerObjectsPerSlab.toLong(), e(16))
        assertEquals(m.traceKmemRecordMin.toLong(), e(17))

        // Range gates implemented in runtime_cfg.h load_device_cfg / cve98260.c:2429.
        assertTrue("timer_obj in (0, 1<<20]", f(22) > 0L && f(22) <= (1L shl 20))
        assertTrue("itimer_size <= timer_obj", f(16) > 0L && f(16) <= f(22))
        assertEquals("itimer_node aligned to 8", 0L, f(17) and 7L)
        assertEquals("cred_cap_stride == 8", 8L, e(2))
        assertEquals("timer_objects_per_slab == itimer_size*pad gate: objects_per_slab * itimer_size == 8192 (cve98260.c:2429)", 8192L, f(16) * e(16))
        assertTrue("timer_objects_per_slab power of two", e(16) > 0L && (e(16) and (e(16) - 1L)) == 0L)
        assertTrue("cred_uid_off < cred_off_security", f(23) < f(24))
        assertTrue("selinux blob off <= 4096", f(30) >= 0L && f(30) <= 4096L)
        assertTrue("selinux osid/sid <= 64", e(5) in 0L..64L && e(6) in 0L..64L)
        assertTrue("enforcing bias in [-128,128]", m.selinuxEnforcingBias in -128..128)
        assertTrue("trace offsets <= 128", listOf(e(8), e(9), e(10), e(11)).all { it in 0L..128L })
        assertTrue("trace page offsets <= 128", listOf(e(12), e(13), e(14), e(15)).all { it in 0L..128L })
        assertTrue("trace_kmem_record_min in [24,128]", e(17) in 24L..128L)
        assertTrue("timer rb rel < itimer_size, aligned to 8", e(3) >= 0L && e(4) >= 0L && e(3) < f(16) && e(4) < f(16) && e(3) and 7L == 0L && e(4) and 7L == 0L)
        assertTrue("cred cap offsets ordered inside the cred blob", e(0) >= 0L && e(1) >= e(0) && e(1) + 8L * e(2) <= f(24))
    }

    // ------------------------------------------------------------------
    // 5) cfg geometry is consumed at run time, never shadowed by C defines
    // ------------------------------------------------------------------

    @Test fun adaptiveSourceConsumesCfgGeometryInsteadOfShadowingIt() {
        val srcFile = listOf("../payload/src/ek98260-6.12/cve98260.c", "payload/src/ek98260-6.12/cve98260.c")
            .map { File(it) }.firstOrNull { it.isFile }
            ?: error("cve98260.c not found, cwd=" + File(".").absolutePath)
        val src = srcFile.readText()
        // No numeric #define may shadow a cfg geometry field again.
        val shadow = Regex("""(?m)^\s*#\s*define\s+(NTIMERS|VICTIM_IDX|PREFILL_TIMERS|VMA_COUNT|LOCKERS)\s+[0-9]""").find(src)
        assertTrue("shadowing define found: " + shadow?.value, shadow == null)
        // Live geometry accessors read the validated g_cfg fields.
        for (line in listOf(
            "#define NTIMERS ((int)g_cfg.ntimers)",
            "#define VICTIM_IDX ((int)g_cfg.victim_idx)",
            "#define PREFILL_TIMERS NTIMERS",
            "#define LOCKERS ((int)g_cfg.lockers)",
            "#define VMA_COUNT ((unsigned long)g_cfg.vma_count)",
        )) assertTrue("missing cfg accessor: $line", src.contains(line))
        fun intDefine(name: String): Long =
            Regex("""(?m)^#define\s+$name\s+(\d+)""").find(src)?.groupValues?.get(1)?.toLong()
                ?: error("missing numeric define $name")
        val timerCap = intDefine("TIMER_TABLE_CAP")
        val lockerCap = intDefine("LOCKER_TABLE_CAP")
        val vmaMax = intDefine("VMA_COUNT_MAX")
        assertTrue("timer table capacity must cover the 4096-timer profile, got $timerCap", timerCap >= 4096L)
        assertTrue("locker CPU table capacity must be >= 4 and validate 1..4, got $lockerCap", lockerCap == 4L)
        assertTrue("VMA hard ceiling must cover the emitted vmaCount, got $vmaMax", vmaMax >= 50000L)
        assertTrue(src.contains("_Static_assert(LOCKER_TABLE_CAP >= 4"))
        // Every table touched at run time is sized by compile-time capacity, not by the cfg.
        for (decl in listOf(
            "timer_t g_timers[TIMER_TABLE_CAP];",
            "locker_cpus[LOCKER_TABLE_CAP] = { 1, 3, 4, 5 };",
            "unsigned long long timers[TIMER_TABLE_CAP];",
            "unsigned long long slab_base[TIMER_TABLE_CAP];",
            "int slab_cnt[TIMER_TABLE_CAP], own[TIMER_TABLE_CAP];",
        )) assertTrue("table not capacity-sized: $decl", src.contains(decl))
        assertFalse("timer array must not be cfg-sized", src.contains("g_timers[NTIMERS]"))
        // The range gates run right after load_device_cfg(), before any kernel interaction.
        val gateCall = src.indexOf("if (!validate_runtime_geometry()) {")
        assertTrue("validate_runtime_geometry() must be called", gateCall >= 0)
        assertTrue("geometry gate must follow load_device_cfg", gateCall > src.indexOf("if (!load_device_cfg()) {"))
        for (gate in listOf(
            "g_cfg.ntimers < 1 || g_cfg.ntimers > (uint64_t)TIMER_TABLE_CAP",
            "g_cfg.victim_idx >= g_cfg.ntimers",
            "g_cfg.lockers < 1 || g_cfg.lockers > (uint64_t)LOCKER_TABLE_CAP",
            "g_cfg.vma_count < 1 || g_cfg.vma_count > (uint64_t)VMA_COUNT_MAX",
            "g_cfg.vma_count > (uint64_t)(SIZE_MAX / PAGE)",
        )) assertTrue("missing cfg range gate: $gate", src.contains(gate))
        assertTrue("prefill must follow cfg timer count", src.contains("prefill_timers(PREFILL_TIMERS);"))

        // The BSN profile blob the app actually emits must fit those gates, including lockers = 3.
        val blob = ConfigGen.cfgBytesFor(ConfigGen.profileFor(adaptiveRelease)!!)!!
        val bb = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
        fun f(i: Int): Long = bb.getLong(12 + 8 * i)
        val ntimers = f(33)
        val victimIdx = f(34)
        val lockers = f(36)
        val vmaCount = f(37)
        assertTrue("ntimers $ntimers outside 1..$timerCap", ntimers in 1L..timerCap)
        assertTrue("victimIdx $victimIdx outside 0..<ntimers", victimIdx >= 0L && victimIdx < ntimers)
        assertTrue("lockers $lockers outside 1..$lockerCap", lockers in 1L..lockerCap)
        assertEquals("profile emits lockers=3 and the binary uses exactly 3", 3L, lockers)
        assertTrue("vmaCount $vmaCount outside 1..$vmaMax", vmaCount in 1L..vmaMax)
        assertEquals("victim slot 2048 is valid for the emitted timer count", 2048L, victimIdx)
    }
}
