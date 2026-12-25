package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Regression guards for kernel detection and calibration-cache saving. */
class KernelReleaseGateTest {
    private fun src(name: String) = File("src/main/kotlin/com/extractkit/app", name).readText()

    @Test fun preflightRejectsShellErrorTextAndFallsBackToLocalRelease() {
        val run = src("RunModel.kt")
        val pre = run.substringAfter("private suspend fun preflight(").substringBefore("private fun selectedChain(")
        assertTrue(pre.contains("it.first == 0"))
        assertTrue(pre.contains("KernelRelease.current()"))
        assertFalse("error string must not be passed to ChainGate", pre.contains("Shell.exec(\"uname -r\").second.trim()"))
        val kernel = src("ChainGate.kt")
        assertTrue(kernel.contains("Os.uname().release"))
        assertTrue(kernel.contains("System.getProperty(\"os.version\")"))
    }

    @Test fun unadaptedGateSaysCalibrateAndHomeUsesSameRelease() {
        val gate = src("ChainGate.kt")
        assertFalse(gate.contains("无内核匹配"))
        assertEquals(6, Regex("\"未适配·去标定\"").findAll(gate).count())
        assertTrue(gate.indexOf("ChainKind.EK53361 -> if (Ek53361Table.forKernel(kernel) != null) null") in 0 until gate.indexOf("else GateBlock(\"未适配"))
        assertTrue(src("GlassMainActivity.kt").contains("KernelRelease.current()"))
    }
}
