package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Ek98937AbiGateTest {
    private val patched = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
    private val other = "6.6.118-android15-8-g0908354dac1b-ab16143355-4k"

    @Test fun patchedReleaseIsRefusedEvenWithExplicitPlan() {
        assertTrue(Ek98937.isPatchedRelease(patched))
        assertEquals(Ek98937.GATE_PATCHED, Ek98937.abiGate(patched, null))
        assertEquals(Ek98937.GATE_PATCHED, Ek98937.abiGate(patched, "0x8:0x25ebac8:@0x2201780"))
    }

    @Test fun patchedReleaseMatchIsExactGitSuffixNotSubstringOrKmi() {
        assertTrue(Ek98937.isPatchedRelease("6.6.118-android15-8-G554929766A0D-abogki1-4k"))
        assertFalse(Ek98937.isPatchedRelease(other))
        assertFalse(Ek98937.isPatchedRelease("6.6.118-android15-8-g554929766a0d0-4k"))
        assertFalse(Ek98937.isPatchedRelease("6.6.118-android15-8-g554929766a0"))
        assertFalse(Ek98937.isPatchedRelease("6.6.118-g554929766a0d-extra-g554929766a0d"))
    }

    @Test fun unknownAbiWithBlankOrMissingPlanIsRefused() {
        assertEquals(Ek98937.GATE_UNVERIFIED, Ek98937.abiGate(other, null))
        assertEquals(Ek98937.GATE_UNVERIFIED, Ek98937.abiGate(other, ""))
        assertEquals(Ek98937.GATE_UNVERIFIED, Ek98937.abiGate(other, "   "))
    }

    @Test fun onlyExplicitNonblankPlanCanPassPreflightOnUnpatchedUnknownAbi() {
        assertNull(Ek98937.abiGate(other, "0x8:0x25ebac8:@0x2201780"))
        assertNull(Ek98937.abiGate("unknown-experimental-release", "0x10:0x20"))
    }

    @Test fun liveModuleDetectionMatchesExactFirstColumn() {
        assertTrue(Ek98937.moduleLive("kernelsu 123456 0 - Live 0x0000000000000000 (O)"))
        assertTrue(Ek98937.moduleLive("foo 1 0 - Live 0x0\nkernelsu 9 0 - Live 0x0\nbar 2 0 - Live 0x0"))
        assertFalse(Ek98937.moduleLive("kernelsu_backup 1 0 - Live 0x0"))
        assertFalse(Ek98937.moduleLive(" kernelsu 1 0 - Live 0x0"))
        assertFalse(Ek98937.moduleLive(""))
        assertFalse(Ek98937.moduleLive(null))
    }
}