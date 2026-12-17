package com.extractkit.app

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Locks the packaged GL3_OPS engine to r16: anchor-free operands and the repaired waiter epilogue branch. */
class Ek98937CandidateAssetTest {
    private val candidate = File("src/main/assets/payload/ek98937/ek98937_engine_ops")
    private val rxOff = 0x1cf00
    private val rxVa = 0x220f00

    private fun word(data: ByteArray, va: Int): Int =
        ByteBuffer.wrap(data, rxOff + va - rxVa, 4).order(ByteOrder.LITTLE_ENDIAN).int

    @Test fun packagedCandidateDropsLegacyAnchorAndRestoresWaiterBranch() {
        assertTrue("missing packaged candidate: ${candidate.absolutePath}", candidate.isFile)
        val data = candidate.readBytes()
        assertEquals(0xaa0a03e8.toInt(), word(data, 0x221a30)) // mov x8, x10
        assertEquals(0xd503201f.toInt(), word(data, 0x221a34)) // dropped anchor low half
        assertEquals(0xd503201f.toInt(), word(data, 0x221a3c)) // dropped task high half
        assertEquals(0xd503201f.toInt(), word(data, 0x221a40)) // dropped anchor high half
        assertEquals(0xaa1f03eb.toInt(), word(data, 0x221a4c)) // mov x11, xzr
        assertEquals(0xaa0a03ec.toInt(), word(data, 0x221a54)) // mov x12, x10
        assertEquals(0xd503201f.toInt(), word(data, 0x221a60)) // dropped anchor subtraction
        assertEquals(0xd503201f.toInt(), word(data, 0x2220d8)) // dropped anchor load
        assertEquals(0xaa1403e9.toInt(), word(data, 0x2220f0)) // mov x9, x20
        assertEquals(0x7100051f, word(data, 0x222138)) // cmp w8, #1; r15 branched here before restoring x25
        assertEquals(0x17fffef0, word(data, 0x222140)) // b 0x221d00; restore path at 0x22213c now executes first
    }
}
