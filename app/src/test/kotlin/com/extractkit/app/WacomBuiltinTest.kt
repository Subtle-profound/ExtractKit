package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * 9.755: every built-in profile is regenerated from its own boot image and must pass the
 * 105-key upstream tracefs contract. Legacy kernels have no handle_events and no KCFI gate;
 * every kernel carries a resolved tracefs cred site: 6.1/6.6 call kmem_cache_alloc,
 * while the profiled 6.12 builds call kmem_cache_alloc_noprof.
 */
class WacomBuiltinTest {

    private val assets = File("src/main/assets")

    // Return-address low 21 bits of prepare_creds' first cred allocation in each real image.
    private val expectedCredSites = mapOf(
        "6.1.128-android14-11-g52c266270871" to 254532,
        "6.1.128-android14-11-gdb3dc12cc397" to 764488,
        "6.1.157-android14-11-g01d7b7f7ad74" to 1007940,
        "6.1.157-android14-11-g08de1e2b38ba" to 1007940,
        "6.1.157-android14-11-g12ec16899c1d" to 581224,
        "6.1.157-android14-11-g17aaa32c57d4" to 581224,
        "6.1.157-android14-11-g2646292297b1" to 945260,
        "6.1.157-android14-11-g3306a328b7be" to 1008624,
        "6.1.157-android14-11-g8ad5c88ab453" to 581224,
        "6.1.157-android14-11-gaaa383620ebf" to 581224,
        "6.1.157-android14-11-gce4c681b9fb2" to 309000,
        "6.1.157-android14-11-gce4e205aeafb" to 309136,
        "6.1.157-android14-11-geea2a15bc40e" to 309000,
        "6.1.157-android14-11-maybe-dirty" to 937768,
        "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k" to 1652196,
        "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k" to 1624324,
        "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k" to 1683964,
        "6.12.69-android16-6-g5fd39602326e-ab16372235-4k" to 1087988,
        "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k" to 1225568,
        "6.6.118-android15-8-g0908354dac1b-ab16143355-4k" to 933988,
        "6.6.118-android15-8-g554929766a0d-abogki544555896-4k" to 230488,
        "6.6.118-android15-8-g893e848657cc-4k" to 939612,
        "6.6.118-android15-8-ga812a1946391-abogki576098434-4k" to 231180,
        "6.6.118-android15-8-gf17133276a57-abogki518694926-4k" to 341664,
        "6.6.139-android15-8-g160d27909d27-abogki586174352-4k" to 244348,
        "6.6.30-android15-8-g1717db422626-abogki388572729-4k" to 1319976,
        "6.6.30-android15-8-ge59d9bc7b81b-4k" to 930760,
        "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k" to 413448,
    )

    private fun sha256(b: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(b)
        val sb = StringBuilder(d.size * 2)
        for (x in d) sb.append(String.format("%02x", x.toInt() and 0xff))
        return sb.toString()
    }

    @Test
    fun everyEntryMatchesItsPinnedBytes() {
        assumeTrue("assets 不在预期位置: " + assets.absolutePath, assets.isDirectory)
        assertTrue("built-in table is empty", WacomBuiltin.ENTRIES.isNotEmpty())
        for (e in WacomBuiltin.ENTRIES) {
            val f = File(assets, e.asset)
            assertTrue("missing asset: " + e.asset, f.isFile)
            val b = f.readBytes()
            assertEquals("size of " + e.asset, e.size, b.size)
            assertEquals("sha256 of " + e.asset, e.sha256, sha256(b))
        }
    }

    @Test
    fun everyEntryIsAValidProfileForItsOwnRelease() {
        assumeTrue("assets 不在预期位置: " + assets.absolutePath, assets.isDirectory)
        val re = Regex("\"release\"\\s*:\\s*\"([^\"]*)\"")
        for (e in WacomBuiltin.ENTRIES) {
            val json = File(assets, e.asset).readText()
            val release = re.find(json)?.groupValues?.get(1)
            assertEquals("release inside " + e.asset, e.release, release)
            val problems = WacomCalib.validate(json)
            assertTrue(e.asset + " is not a valid profile: " + problems, problems.isEmpty())
        }
    }

    @Test
    fun everyEntryFitsUpstreamTracefsEngineLayout() {
        assumeTrue("assets 不在预期位置: " + assets.absolutePath, assets.isDirectory)
        val num = Regex("\"([a-z0-9_]+)\"\\s*:\\s*([0-9]+)")
        assertEquals("the upstream generator covers every built-in kernel", WacomBuiltin.ENTRIES.size, 28)
        assertEquals("every built-in kernel pins its real cred site", 28, expectedCredSites.size)
        var modern = 0
        var legacy = 0
        for (e in WacomBuiltin.ENTRIES) {
            val json = File(assets, e.asset).readText()
            val v = num.findAll(json).associate { it.groupValues[1] to it.groupValues[2].toLong() }
            val eff = v["cred_cap_effective_off"] ?: error("no effective offset: " + e.release)
            val req = v["cred_req"] ?: error("no cred_req: " + e.release)
            val bytes = v["cred_bytes"] ?: error("no cred_bytes: " + e.release)
            val bset = v["cred_cap_bset_off"] ?: error("no bounding offset: " + e.release)
            val rcu = v["cred_rcu_off"] ?: error("no cred_rcu_off: " + e.release)
            val rcuSize = v["cred_rcu_size"] ?: error("no cred_rcu_size: " + e.release)
            val site = v["cred_site_low21"] ?: error("no cred_site_low21: " + e.release)
            assertEquals("tracefs cred site low21: " + e.release, expectedCredSites[e.release]!!.toLong(), site)
            assertTrue("tracefs cred site must be usable: " + e.release, site in 1 until (1 shl 21))
            val hs = v["input_handle_size"] ?: error("no input_handle_size: " + e.release)
            val dev = v["input_dev_size"] ?: error("no input_dev_size: " + e.release)
            assertEquals("effective field precedes bounding set: " + e.release, eff + 8, bset)
            assertEquals("credential request is the object width: " + e.release, bytes, req)
            assertTrue("credential layout does not fit: " + e.release, req in 1..256 && eff + 8 <= req && rcu + rcuSize <= req)
            assertEquals(40L, v["input_handle_events_off"] ?: error("events offset missing: " + e.release))
            val k1 = v["kcfi_handle_events"] ?: error("no kcfi_handle_events: " + e.release)
            val k2 = v["kcfi_handler_event"] ?: error("no kcfi_handler_event: " + e.release)
            val syms = Regex("\"sym_ihe_default\": \"([^\"]+)\"").find(json)?.groupValues?.get(1) ?: error("no fallback symbol: " + e.release)
            assertTrue("fallback must be a canonical kernel VA: " + e.release, syms.matches(Regex("0xffff[0-9a-f]{12}")))
            if (hs == 88L) {
                modern++
                assertEquals("6.12 input_dev layout: " + e.release, 1592L, dev)
                assertEquals("IHE KCFI oracle: " + e.release, 3573752639L, k1)
                assertEquals("inject_event KCFI oracle: " + e.release, 1895857215L, k2)
            } else {
                legacy++
                assertTrue("6.1/6.6 input_dev layout: " + e.release, dev in 1600L..1640L && dev >= v["input_dev_inhibited_off"]!! + 1)
                assertEquals("legacy has no input_handle_events_default: " + e.release, 80L, hs)
                assertEquals("legacy KCFI host gate is disabled: " + e.release, 0L, k1)
                assertEquals("legacy KCFI host gate is disabled: " + e.release, 0L, k2)
            }
        }
        assertEquals(5, modern)
        assertEquals(23, legacy)
    }

    @Test
    fun lookupIsPerBuildNotPrefix() {
        val k = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
        assertTrue("exact: " + k, WacomBuiltin.forKernel(k) != null)
        assertTrue("same build + suffix", WacomBuiltin.forKernel(k + "-x") != null)
        assertTrue("same build, other stamp", WacomBuiltin.forKernel("6.6.118-android15-8-g554929766a0d-abogki123456789-4k") != null)
        assertTrue("bare prefix", WacomBuiltin.forKernel("6.6.118-android15-8") == null)
        assertTrue("other hash", WacomBuiltin.forKernel("6.6.118-android15-8-gdeadbeef00-abogki576098434-4k") == null)
        assertTrue(WacomBuiltin.forKernel("6.9.9-android16-0-gdeadbeef") == null)
    }
}
