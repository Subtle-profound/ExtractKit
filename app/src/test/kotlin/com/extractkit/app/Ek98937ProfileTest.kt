package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class Ek98937ProfileTest {
    private val stext = 0xffffffc008010000UL
    private val initTask = stext + 0x2201780UL

    private fun sidecar(vararg rows: Pair<String, ULong>): ByteArray {
        val names = rows.associate { (name, addr) -> name to addr.toLong() }
        return EkSymsStore.build(names, "6.1.157-test").toByteArray(Charsets.UTF_8)
    }

    @Test fun readsHighHalfKernelAddressesFromCalibrationFormat() {
        assertEquals("0x2201780", Ek98937Profile.initTaskOffset(sidecar("_text" to stext - 0x10000UL, "_stext" to stext, "init_task" to initTask)))
    }

    @Test fun acceptsCrLfLeadingZeroesAndUppercaseHex() {
        val upper = "# format: 1\r\n_stext 0xFFFFFFC008010000\r\ninit_task 0xFFFFFFC00A211780\r\n"
        assertEquals(0x2201780UL, Ek98937Profile.parse(upper.toByteArray())!!.initTaskOffset)
        val padded = "_stext 0x00001000\ninit_task 0x02202780\n"
        assertEquals(0x2201780UL, Ek98937Profile.parse(padded.toByteArray())!!.initTaskOffset)
    }

    @Test fun orderDoesNotChangeOffsetButMissingOrReversedSymbolsDo() {
        assertEquals("0x2201780", Ek98937Profile.initTaskOffset(sidecar("init_task" to initTask, "_stext" to stext)))
        assertNull(Ek98937Profile.parse(sidecar("_stext" to stext)))
        assertNull(Ek98937Profile.parse(sidecar("init_task" to initTask)))
        assertNull(Ek98937Profile.parse(sidecar("_stext" to initTask, "init_task" to stext)))
        assertNull(Ek98937Profile.parse(sidecar("_stext" to stext, "init_task" to stext)))
        assertNull(Ek98937Profile.parse(null))
        assertNull(Ek98937Profile.parse(ByteArray(0)))
    }

    @Test fun rejectsMalformedOrConflictingRows() {
        val good = "_stext 0x"+stext.toString(16)+"\ninit_task 0x"+initTask.toString(16)+"\n"
        assertNotNull(Ek98937Profile.parse(good.toByteArray()))
        assertNull(Ek98937Profile.parse((good + "# late header\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "init_task 0x123\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "junk\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "init_task 0x123 junk\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "init_task 0x\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "init_task 0x10000000000000000\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "init_task 123\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + "init_task 0xz\n").toByteArray()))
        assertNull(Ek98937Profile.parse((good + " init_task 0x123\n").toByteArray()))
    }

    @Test fun rejectsOffsetThatDoesNotFitTheChainLimit() {
        assertNull(Ek98937Profile.initTaskOffset(sidecar("_stext" to 1UL, "init_task" to 0x8000000000000001UL)))
        assertNotNull(Ek98937Profile.initTaskOffset(sidecar("_stext" to 1UL, "init_task" to 0x8000000000000000UL)))
    }

    private val ext4Offset = 0x25dbac8UL
    private val utsOffset = 0x2699dc0UL
    private fun planRows(uts: ULong = utsOffset) = sidecar(
        "_stext" to stext, "init_task" to initTask,
        "ext4_fs_type" to stext + ext4Offset, "init_uts_ns" to stext + uts,
    )

    @Test fun ignoresSymbolsThatTheChainDoesNotPlanFrom() {
        val symbols = Ek98937Profile.parse(planRows())
        assertNotNull(symbols)
        assertEquals(initTask - stext, symbols!!.initTaskOffset)
    }
}
