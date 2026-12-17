package com.extractkit.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class Ek98937RootTest {
    private fun helper(): ByteArray = ByteArray(0x90).also {
        listOf(0x6c to 0xb8024423.toInt(), 0x88 to 0xf9041c22.toInt(), 0x8c to 0xf9042022.toInt()).forEach { (off, word) ->
            for (i in 0..3) it[off + i] = (word ushr (8 * i)).toByte()
        }
    }
    private fun word(b: ByteArray, off: Int): Int {
        var v = 0
        for (i in 0..3) v = v or ((b[off + i].toInt() and 0xff) shl (8 * i))
        return v
    }
    private fun layout(real: String = "0x830", cred: String = "0x838", uid: Int = 4): Map<String, String> {
        val ids = listOf("uid", "gid", "suid", "sgid", "euid", "egid", "fsuid", "fsgid")
        return mapOf("task_real_cred" to real, "task_cred" to cred, "cred_usage" to "0x0") +
            ids.mapIndexed { i, k -> "cred_$k" to "0x" + Integer.toHexString(uid + i * 4) }
    }

    @Test fun calibratedG17OffsetsRewriteExactlyTwoInstructions() {
        val src = helper()
        val out = Ek98937Root.patch(src, layout())
        assertNotNull(out)
        assertEquals(0xf9041822.toInt(), word(out!!, 0x88)) // str x2,[x1,#0x830]
        assertEquals(0xf9041c22.toInt(), word(out, 0x8c))      // str x2,[x1,#0x838]
        assertArrayEquals(src.copyOfRange(0, 0x88), out.copyOfRange(0, 0x88))
        assertArrayEquals(src.copyOfRange(0x90, src.size), out.copyOfRange(0x90, out.size))
    }

    @Test fun originalOffsetsAreIdempotent() {
        val src = helper()
        val out = Ek98937Root.patch(src, layout("0x838", "0x840"))
        assertArrayEquals(src, out)
        assertArrayEquals(src, src)
    }

    @Test fun incompleteOrUnencodableLayoutFailsClosed() {
        val src = helper()
        assertNull(Ek98937Root.patch(src, null))
        assertNull(Ek98937Root.patch(src, mapOf("task_real_cred" to "0x830")))
        assertNull(Ek98937Root.patch(src, layout("0x839", "0x840")))
        assertNull(Ek98937Root.patch(src, layout("0x10000", "0x840")))
        assertNull(Ek98937Root.patch(src, layout("0x830", "0x830")))
        assertNull(Ek98937Root.patch(src, layout("0x830x", "0x840")))
        assertNull(Ek98937Root.patch(src, layout("0X830", "0x840")))
    }

    @Test fun unknownHelperBytesAreNotPatched() {
        val changed = helper().also { it[0x88] = 1 }
        assertNull(Ek98937Root.patch(changed, layout()))
        assertNull(Ek98937Root.patch(ByteArray(8), layout()))
    }

    @Test fun sixSixPaddingWidensZeroingWindowWithoutTouchingRelocations() {
        val src = helper()
        val out = Ek98937Root.patch(src, layout(uid = 8))!!
        assertEquals(0xb8028423.toInt(), word(out, 0x6c)) // str w3,[x1],#0x28: +4..+0x24
        assertArrayEquals(src.copyOfRange(0, 0x6c), out.copyOfRange(0, 0x6c))
        assertArrayEquals(src.copyOfRange(0x70, 0x88), out.copyOfRange(0x70, 0x88))
        assertArrayEquals(src.copyOfRange(0x90, src.size), out.copyOfRange(0x90, out.size))
    }

    @Test fun nonContiguousOrIncompleteCredLayoutFailsClosed() {
        val src = helper()
        val base = layout(uid = 8)
        assertNull(Ek98937Root.patch(src, base - "cred_usage"))
        assertNull(Ek98937Root.patch(src, base - "cred_fsgid"))
        assertNull(Ek98937Root.patch(src, base + ("cred_usage" to "0x4")))
        assertNull(Ek98937Root.patch(src, base + ("cred_usage" to "0x8")))
        assertNull(Ek98937Root.patch(src, base + ("cred_fsgid" to "0x20")))
        assertNull(Ek98937Root.patch(src, base + ("cred_uid" to "0x6")))
        assertNull(Ek98937Root.patch(src, base + ("cred_uid" to "0x2")))
        assertNull(Ek98937Root.patch(src, base + ("cred_fsgid" to "0x25")))
        assertNull(Ek98937Root.patch(src, base + ("cred_uid" to "0x100")))
    }

    @Test fun changedZeroingInstructionIsNotPatched() {
        assertNull(Ek98937Root.patch(helper().also { it[0x6c] = (it[0x6c] + 1).toByte() }, layout(uid = 8)))
    }
}
