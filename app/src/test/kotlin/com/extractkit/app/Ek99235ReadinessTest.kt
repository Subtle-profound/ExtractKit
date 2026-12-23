package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** EK-99235 的 KASLR 由自有引擎 UHID 泄漏取得，不再依赖任何 53361 profile/二进制。 */
class Ek99235ReadinessTest {
    private val outsideRelease = "6.12.58-android16-6-g123456789abc-abogki600000000-4k"

    @Test
    fun everyBundledEntryHasOwnProfileAndLeakAnchors() {
        for (e in Ek99235Table.ENTRIES) {
            assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(e.release))
            assertTrue(File("src/main/assets/" + Ek99235Table.assetPath(e)).isFile)
            val syms = File("src/main/assets/payload/ksyms/ek-${e.token}.ksyms")
            assertTrue("${e.token} missing full syms", syms.isFile)
            val text = syms.readText()
            assertTrue("${e.token} lacks uhid_device_add_worker", text.lineSequence().any {
                val p = it.trim().split(Regex("\\s+")); p.size == 2 && p[0] == "uhid_device_add_worker" && p[1] != "0x0"
            })
        }
    }

    @Test
    fun outsideKernelNeedsLocalCalibration() {
        assertNull(Ek99235Table.forKernel(outsideRelease))
        assertEquals(Ek99235Table.Readiness.NEEDS_CALIBRATION, Ek99235Table.readiness(outsideRelease))
        assertEquals(Ek99235Table.Readiness.READY, Ek99235Table.readiness(outsideRelease, localCalibrated = true))
    }
}
