package com.extractkit.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

class Ek98937ModuleTest {
    private val dir = File("src/main/assets/payload/ek98937/lkm")
    private fun read(kmi: String): ByteArray = File(dir, "ek98937_lkm_$kmi.ko").readBytes()
    private fun u64(b: ByteArray, o: Int): Long { var v = 0L; for (i in 0..7) v = v or ((b[o + i].toInt() and 0xff).toLong() shl (8 * i)); return v }
    private fun u16(b: ByteArray, o: Int): Int = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)
    private fun u32(b: ByteArray, o: Int): Int = u16(b, o) or (u16(b, o + 2) shl 16)
    /** Locate .modinfo by walking the actual ELF section string table, not by assuming one KMI's offsets. */
    private data class Modinfo(val header: Int, val off: Int, val size: Int)
    private fun modinfoOf(b: ByteArray): Modinfo {
        val shoff = u64(b, 0x28).toInt(); val sz = u16(b, 0x3a); val ne = u16(b, 0x3c); val si = u16(b, 0x3e)
        val strHeader = shoff + si * sz; val strOff = u64(b, strHeader + 24).toInt(); val strSize = u64(b, strHeader + 32).toInt()
        for (i in 1 until ne) {
            val h = shoff + i * sz; val no = u32(b, h); if (no < 0 || no >= strSize) continue
            var e = strOff + no; var nm = StringBuilder(); while (b[e] != 0.toByte()) { nm.append(b[e].toInt().toChar()); e++ }
            if (nm.toString() == ".modinfo") return Modinfo(h, u64(b, h + 24).toInt(), u64(b, h + 32).toInt())
        }
        throw AssertionError("no .modinfo")
    }

    @Test fun allSixBundledLkmAdaptToArbitraryReleaseKeepConfigSuffix() {
        val releases = listOf(
            "5.15-android13" to "5.15.202-android13-5.15.202_r00-dirty",
            "5.15-android14" to "5.15.202-dirty",
            "6.1" to "6.1.166-dirty", "6.6" to "6.6.127-4k-g46a034eca005-dirty",
            "6.12" to "6.12.76-4k", "6.18" to "6.18.32-4k-g47cc22554442-dirty"
        )
        for ((kmi, release) in releases) {
            val src = read(kmi); val original = src.copyOf()
            val oldMagic = Ek98937Module.vermagicOf(src); assertNotNull(kmi, oldMagic)
            assertTrue(kmi + " " + oldMagic, oldMagic!!.startsWith(release + " "))
            val suffix = oldMagic.substring(oldMagic.indexOf(' '))
            val fake = release + "-extrakit-runtime-probe"
            val out = Ek98937Module.adapt(src, fake) ?: throw AssertionError("adapt failed $kmi")
            assertArrayEquals(kmi, original, src) // asset bytes untouched by the call
            assertEquals(kmi, fake + suffix, Ek98937Module.vermagicOf(out))
            // Section header fields for .modinfo are rewritten in place; other bytes of the original file stay intact.
            val h = modinfoOf(src).header
            for (i in 0 until src.size) if (i !in h + 24 until h + 40) assertEquals("$kmi byte $i", src[i], out[i])
            assertTrue(kmi + " grows", out.size > src.size && out.size <= src.size + 4096 + suffix.length + 256)
            val mi = modinfoOf(src)
            // The old blob stays orphaned at its original offset; the active copy is appended at the old EOF.
            val newBlob = String(out, src.size, out.size - src.size, StandardCharsets.ISO_8859_1)
            assertTrue(kmi + " zermagic", newBlob.contains("zermagic=" + oldMagic + "\u0000"))
            assertTrue(kmi + " newmagic", newBlob.contains("vermagic=" + fake + suffix + "\u0000"))
        }
    }

    @Test fun sectionHeaderNowPointsAtAppendedBlobAndOtherHeadersStayIntact() {
        val src = read("6.6"); val out = Ek98937Module.adapt(src, "6.6.999-ek-test")!!
        val mi = modinfoOf(src); println("ELFTEST " + Ek98937Module.vermagicOf(src) + " mi=" + mi)
        assertEquals(src.size.toLong(), u64(out, mi.header + 24))
        assertEquals((out.size - src.size).toLong(), u64(out, mi.header + 32))
        // Only the relocated .modinfo header changes among all ELF header/body bytes; no relocations are rewritten.
        for (i in 0 until src.size) if (i !in mi.header + 24 until mi.header + 40) assertEquals("byte $i", src[i], out[i])
        val newBlob = String(out, src.size, out.size - src.size, StandardCharsets.ISO_8859_1)
        // Active copy renames the old key to zermagic so the kernel sees exactly one vermagic.
        assertTrue(newBlob.contains("zermagic=" + Ek98937Module.vermagicOf(src) + "\u0000"))
        val oldVermagic = Ek98937Module.vermagicOf(src)!!
        assertTrue(newBlob.contains("vermagic=6.6.999-ek-test" + oldVermagic.substring(oldVermagic.indexOf(' ')) + "\u0000"))
    
    }

    @Test fun malformedRequestsFailClosed() {
        val src = read("6.12")
        assertNull(Ek98937Module.adapt(src, ""))
        assertNull(Ek98937Module.adapt(src, "6.12.76 bad"))
        assertNull(Ek98937Module.adapt(src, "x".repeat(200)))
        assertNull(Ek98937Module.adapt(ByteArray(128), "6.12.76"))
        assertNull(Ek98937Module.adapt(src.copyOf(src.size - 10), "6.12.76"))
        val mi = modinfoOf(src); val line = String(src, mi.off, mi.size, StandardCharsets.ISO_8859_1).indexOf("vermagic=")
        assertTrue(line > 0)
        val noMagic = src.copyOf(); noMagic[mi.off + line] = 'x'.code.toByte(); assertNull(Ek98937Module.adapt(noMagic, "6.12.76"))
        val truncatedName = src.copyOf(); truncatedName[mi.off + line + 8] = 0; assertNull(Ek98937Module.adapt(truncatedName, "6.12.76"))
        // Also reject a valid-looking magic whose release is empty or contains whitespace.
        assertNull(Ek98937Module.adapt(src, ""))
    }
    @Test fun lkmSelectionCoversAndroid13And14VariantsAndIsNotAWhitelist() {
        assertTrue(Ek98937.lkmAsset("5.15.202-android13-5.15.202_r00-dirty")!!.endsWith("ek98937_lkm_5.15-android13.ko"))
        assertTrue(Ek98937.lkmAsset("5.15.202-dirty")!!.endsWith("ek98937_lkm_5.15-android14.ko"))
        // No version allow-list: unknown KMIs resolve to a lookup miss (missing asset), not a version verdict.
        assertNull(Ek98937.lkmAsset("4.19.900-test"))
        assertNull(Ek98937.lkmAsset("not-a-release"))
        assertEquals("6.6", Ek98937.kmi("6.6.118-android15-8-g554929766a0d-abogki544555896-4k"))
        assertTrue(Ek98937.BUNDLED_LKM.values.all { File(dir, it).length() > 0 })
        assertEquals(6, Ek98937.BUNDLED_LKM.size)
    }

    @Test fun malformedExtendedSectionCountIsRejectedWithoutThrowing() {
        val src = File(dir, "ek98937_lkm_6.6.ko").readBytes()
        // shnum == 0 switches the reader to ELF64 extended numbering (section 0 sh_size).
        val zeroCount = src.copyOf(); zeroCount[0x3c] = 0; zeroCount[0x3d] = 0
        assertNull(Ek98937Module.adapt(zeroCount, "6.6.127"))
        // Section table far past EOF must not index the array before the bounds check runs.
        val badOffset = zeroCount.copyOf()
        for (i in 0..7) badOffset[0x28 + i] = if (i < 4) 0xf0.toByte() else 0x7f.toByte()
        assertNull(Ek98937Module.adapt(badOffset, "6.6.127"))
        assertNull(Ek98937Module.vermagicOf(badOffset))
    }

    @Test fun wrappingSectionOffsetIsRejectedBeforeIndexing() {
        val src = read("6.6"); val zero = src.copyOf(); zero[0x3c] = 0; zero[0x3d] = 0
        // shoff = 0x7fff_ffff_ffff_ffd0: the old `shoff + 40` and `(shoff + 32).toInt()` wrap,
        // turning the header read into a negative array index. The subtraction check must reject first.
        val wrap = zero.copyOf()
        val shoff = longArrayOf(0xd0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f)
        for (i in 0..7) wrap[0x28 + i] = shoff[i].toByte()
        assertNull(Ek98937Module.adapt(wrap, "6.6.127"))
        assertNull(Ek98937Module.vermagicOf(wrap))
    }
}
