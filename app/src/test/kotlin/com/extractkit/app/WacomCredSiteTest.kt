package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Test

/** 9.766: regression coverage for the real tracefs cred allocation-site selector. */
class WacomCredSiteTest {
    private val base = 0xffff00000000L

    private fun putBl(image: ByteArray, pcOff: Int, target: Long) {
        val pc = base + pcOff
        val imm = ((target - pc) shr 2) and 0x03ffffffL
        val w = (0x94000000L or imm).toInt()
        for (i in 0..3) image[pcOff + i] = ((w ushr (i * 8)) and 0xff).toByte()
    }

    private fun putRet(image: ByteArray, pcOff: Int) {
        val w = 0xD65F03C0.toInt()
        for (i in 0..3) image[pcOff + i] = ((w ushr (i * 8)) and 0xff).toByte()
    }

    @Test
    fun bothAllocatorNamesResolveToReturnAddressLow21() {
        val fnOff = 0x100
        val targetOff = 0x500
        for (name in listOf("kmem_cache_alloc", "kmem_cache_alloc_noprof", "kmem_cache_zalloc", "__kmem_cache_alloc_node")) {
            val image = ByteArray(0x1000)
            putBl(image, fnOff + 4, base + targetOff)
            val symbols = mapOf("prepare_creds" to base + fnOff, name to base + targetOff)
            assertEquals(name, (base + fnOff + 8) and 0x1fffffL, TracefsProfile.credSite(image, base, symbols))
        }
    }

    @Test
    fun unrelatedCalleeDoesNotBecomeCredSite() {
        val image = ByteArray(0x1000)
        putBl(image, 0x104, base + 0x500)
        val symbols = mapOf("prepare_creds" to base + 0x100, "kmem_cache_alloc" to base + 0x600, "other" to base + 0x500)
        assertEquals(0L, TracefsProfile.credSite(image, base, symbols))
        assertEquals(0L, TracefsProfile.credSite(image, base, mapOf("prepare_creds" to base + 0x100)))
    }

    @Test
    fun retStopsBeforeALaterAllocCall() {
        val image = ByteArray(0x1000)
        putBl(image, 0x100, base + 0x500)
        putRet(image, 0x104)
        putBl(image, 0x108, base + 0x700)
        val symbols = mapOf("prepare_creds" to base + 0x100, "kmem_cache_alloc" to base + 0x700, "other" to base + 0x500)
        assertEquals(0L, TracefsProfile.credSite(image, base, symbols))
    }
}
