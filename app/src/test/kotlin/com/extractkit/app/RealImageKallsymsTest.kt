package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** Real-image regression for the 6.6.118-g5549 layout (offsets after token_index). */
class RealImageKallsymsTest {
    @Test fun decodesG5549ImageWithOffsetsAfterTokenIndex() {
        val f = listOf(File("../../analysis/g5549.Image"), File("D:/deepseek work/analysis/g5549.Image")).firstOrNull { it.isFile }
        assumeTrue("g5549.Image not present", f != null)
        val r = KallsymsFinder.find(f!!.readBytes())
        assertNotNull("g5549 Image must decode", r)
        assertEquals(111075, r!!.numSyms)
        assertEquals(0xffffffc080000000UL.toLong(), r.relativeBase)
        assertEquals(0xffffffc080010000UL.toLong(), r.symbols["_stext"])
        assertEquals(0xffffffc08217e280UL.toLong(), r.symbols["init_task"])
        assertEquals(0xffffffc0822558a0UL.toLong(), r.symbols["ext4_fs_type"])
        assertEquals(0xffffffc082305308UL.toLong(), r.symbols["init_uts_ns"])
    }
}
