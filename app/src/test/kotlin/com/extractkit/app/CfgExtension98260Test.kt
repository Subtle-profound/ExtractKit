package com.extractkit.app

import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** EXKEXT01 regression: 6.12 geometry is explicit in the wire, never inferred from old defaults. */
class CfgExtension98260Test {
    @Test fun all612ProfilesCarryExplicitPageGfpAndCredSlabSize() {
        val profiles = ConfigGen.PROFILES.filter { it.release.startsWith("6.12.") }
        assertTrue(profiles.isNotEmpty())
        for (p in profiles) {
            val m = p.measured
            assertEquals(p.name, 24, m.tracePageGfpOff)
            assertEquals(p.name, ConfigGen.credSlabObjectBytes(p.offsets.credSize), m.credAlloc)
            assertTrue(p.name, p.offsets.itimerSize * m.timerObjectsPerSlab == 8192)
            val blob = ConfigGen.cfgBytesFor(p)
            assertNotNull(p.name, blob)
            assertTrue(p.name, ConfigGen.cfgBlobValid(blob!!))
        }
    }
    @Test fun extendedFieldsRoundTripThroughWireAndText() {
        val p = ConfigGen.PROFILES.first { it.name.startsWith("APH-AN00") }
        val blob = ConfigGen.cfgBytesFor(p)!!
        val b = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN)
        val count = b.getInt(8); assertEquals(38, count)
        val anchors = b.getInt(12 + count * 8 + 20)
        val ext = 12 + count * 8 + 20 + 4 + anchors * 8
        assertEquals("EXKEXT01", String(blob, ext, 8, Charsets.US_ASCII))
        assertEquals(18, b.getInt(ext + 8)); assertEquals(0, b.getInt(ext + 12))
        assertEquals(p.measured.credCapInheritableOff.toLong(), b.getLong(ext + 16))
        assertEquals(p.measured.credCapEffectiveOff.toLong(), b.getLong(ext + 16 + 8))
        assertEquals(p.measured.selinuxEnforcingBias.toLong(), b.getLong(ext + 16 + 7 * 8))
        assertEquals(24L, b.getLong(ext + 16 + 14 * 8))
        val back = ProfileStore.parse(ProfileStore.serialize(p))!!
        assertEquals(p.measured, back.measured)
    }
    @Test fun rejectsLegacyTruncatedCorruptAndTrailingCfg() {
        val blob = ConfigGen.cfgBytesFor(ConfigGen.PROFILES.first { it.name.startsWith("APH-AN00") })!!
        assertFalse("legacy cfg must be rejected", ConfigGen.cfgBlobValid(blob.copyOf(blob.size - 160)))
        assertFalse(ConfigGen.cfgBlobValid(blob.copyOf(blob.size - 1)))
        assertFalse(ConfigGen.cfgBlobValid(blob + byteArrayOf(0)))
        val badMagic = blob.clone(); badMagic[0] = 'X'.code.toByte(); assertFalse(ConfigGen.cfgBlobValid(badMagic))
        val badCount = blob.clone(); ByteBuffer.wrap(badCount).order(ByteOrder.LITTLE_ENDIAN).putInt(8, 37); assertFalse(ConfigGen.cfgBlobValid(badCount))
        val badExtCount = blob.clone(); ByteBuffer.wrap(badExtCount).order(ByteOrder.LITTLE_ENDIAN).putInt(blob.size - 152, 17); assertFalse(ConfigGen.cfgBlobValid(badExtCount))
    }
}