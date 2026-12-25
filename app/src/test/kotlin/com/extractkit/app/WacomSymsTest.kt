package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WacomSymsTest {

    private val template = """
        # format: 1
        # kernel_release: 6.6.118-android15-8-g554929766a0d-abogki544555896-4k
        # symbol_count: 3
        # note: link-time VAs; ko_patch adds the boot slide
        _printk ffffffc08055c014
        prepare_creds ffffffc0801f2938
        synchronize_rcu ffffffc08035a86c
    """.trimIndent()

    @Test
    fun namesSkipHeaders() {
        assertEquals(listOf("_printk", "prepare_creds", "synchronize_rcu"), WacomSyms.names(template))
    }

    @Test
    fun buildRewritesHeaderAndAddresses() {
        // hex literals above Long.MAX_VALUE are rejected by the compiler, so parse as unsigned
        val addrs = mapOf(
            "_printk" to java.lang.Long.parseUnsignedLong("ffffffc0800d3710", 16),
            "prepare_creds" to java.lang.Long.parseUnsignedLong("ffffffc08019b1d0", 16),
        )
        val b = WacomSyms.build(template, "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", addrs)
        assertEquals(2, b.symbols)
        assertEquals(listOf("synchronize_rcu"), b.missing)
        assertTrue(b.text.contains("# kernel_release: 6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"))
        assertTrue(b.text.contains("# symbol_count: 2"))
        assertTrue(b.text.contains("_printk ffffffc0800d3710"))
        assertTrue(!b.text.contains("synchronize_rcu"))
    }

    @Test
    fun familyPicksTemplate() {
        assertTrue(WacomSyms.templateAsset("6.12").endsWith("ek99491tracefs_syms-6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.txt"))
        assertTrue(WacomSyms.templateAsset("6.6").endsWith("ek99491tracefs_syms-6.6.118-android15-8-g554929766a0d-abogki544555896-4k.txt"))
        assertTrue(WacomSyms.templateAsset(null).endsWith("ek99491tracefs_syms-6.6.118-android15-8-g554929766a0d-abogki544555896-4k.txt"))
    }

    @Test
    fun buildUnionEmitsSupersetSortedByAddress() {
        // 435-name union asset has 435 names; even if this kernel only resolves 3,
        // the emitted rows must be sorted by address and carry the superset note.
        val union = "___ratelimit\n_printk\nprepare_creds\nsynchronize_rcu\n"
        val addrs = mapOf(
            "___ratelimit" to 0x1000L,
            "_printk" to 0x2000L,
            "prepare_creds" to 0x3000L,
        )
        val b = WacomSyms.buildUnion(union, "6.6.118-gTEST", addrs)
        assertEquals(3, b.symbols)
        assertEquals(listOf("synchronize_rcu"), b.missing)
        assertTrue(b.text.contains("# symbol_count: 3"))
        assertTrue(b.text.contains("full UND-union superset"))
        // sorted by address: ___ratelimit(0x1000) < _printk(0x2000) < prepare_creds(0x3000)
        val rows = b.text.lineSequence().filter { !it.startsWith("#") && it.isNotBlank() }.toList()
        assertEquals(listOf("___ratelimit 1000", "_printk 2000", "prepare_creds 3000"), rows)
    }

    @Test
    fun packagedUnionHasExpectedSize() {
        val txt = java.io.File("src/main/assets/symlib/UND_UNION.txt").readText()
        val names = WacomSyms.unionNames(txt)
        assertTrue("union asset must have >= 400 names, got " + names.size, names.size >= 400)
        assertTrue(names.contains("_stext"))
        assertTrue(names.contains("__x64_sys_close")) // x86 entry kept for forward-compat
    }

    @Test
    fun validatorRejectsTablesTheCPatcherWouldReject() {
        val addrs = mapOf(
            "_printk" to 0x2000L,
            "prepare_creds" to 0x3000L,
            "synchronize_rcu" to 0x4000L,
        )
        val release = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
        val good = WacomSyms.build(template, release, addrs).text
        assertTrue(WacomSyms.validate(good, release).toString(), WacomSyms.validate(good, release).isEmpty())
        assertTrue(WacomSyms.validate(good, release.replace("g554", "g555")).isNotEmpty())
        assertTrue(WacomSyms.validate(good.replace("symbol_count: 3", "symbol_count: 2"), release).isNotEmpty())
        assertTrue(WacomSyms.validate(good.replace("_printk 2000", "_printk 0"), release).isNotEmpty())
        assertTrue(WacomSyms.validate(good.replace("_printk 2000", "_printk nope"), release).isNotEmpty())
        assertTrue(WacomSyms.validate(good.replace("format: 1", "format: 2"), release).isNotEmpty())
        assertTrue(WacomSyms.validate(good + "_printk 2000\n", release).isNotEmpty())
    }

    @Test
    fun releaseIsReadBackFromHeader() {
        val txt = WacomSyms.build(template, "6.1.99-android14-11-gdeadbeef-ab1-4k", emptyMap()).text
        assertEquals("6.1.99-android14-11-gdeadbeef-ab1-4k",
            WacomCalibStore.symsReleaseIn(txt.toByteArray(Charsets.UTF_8)))
    }
}
