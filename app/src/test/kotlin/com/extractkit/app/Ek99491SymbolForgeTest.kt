package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** 9.620: bundled KO requirements, attachment-derived table and calibrated candidate validation. */
class Ek99491SymbolForgeTest {
    private val root = File("src/main/assets/payload/ek99491tracefsraw")
    private val gea = File(root, "syms/ek99491_syms-" + Ek99491Symbols.CALIBRATED_RELEASE + ".txt")

    @Test fun officialKoRequirementsEqualKotlinSnapshot() {
        val bytes = File(root, "ko/ek99491_kernel.ko").readBytes()
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(0x464c457f, b.getInt(0))
        val shoff = b.getLong(0x28).toInt()
        val shentsize = b.getShort(0x3a).toInt()
        val shnum = b.getShort(0x3c).toInt()
        var undefined = emptySet<String>()
        for (i in 0 until shnum) {
            val sh = shoff + i * shentsize
            if (b.getInt(sh + 4) != 2) continue // SHT_SYMTAB
            val off = b.getLong(sh + 24).toInt()
            val size = b.getLong(sh + 32).toInt()
            val link = b.getInt(sh + 40)
            val str = shoff + link * shentsize
            val strOff = b.getLong(str + 24).toInt()
            val names = HashSet<String>()
            for (s in off until off + size step 24) {
                val nameOff = b.getInt(s)
                if (b.getShort(s + 6).toInt() != 0 || nameOff <= 0) continue
                val sb = StringBuilder()
                var q = strOff + nameOff
                while (q in bytes.indices && bytes[q].toInt() != 0) {
                    sb.append((bytes[q].toInt() and 255).toChar())
                    q++
                }
                val name = sb.toString()
                if (name.isNotEmpty() && !name.startsWith("$")) names += name
            }
            undefined = names
        }
        val expected = undefined + "init_cred"
        assertEquals(243, undefined.size)
        assertEquals(244, expected.size)
        assertEquals(expected, Ek99491Symbols.REQUIRED.toSet())
        assertEquals(244, Ek99491Symbols.REQUIRED.toSet().size)
    }

    @Test fun attachmentDerivedTableIsCanonicalAndRoundTrips() {
        val bytes = gea.readBytes()
        val text = bytes.toString(Charsets.UTF_8)
        assertEquals(244, text.lines().count { it.isNotEmpty() })
        val forged = Ek99491Symbols.forgeFromCalibration(text, emptySet())
        assertNull(forged.text?.let { if (it == text) null else "not canonical" })
        assertEquals(244, forged.text?.lines()?.count { it.isNotEmpty() })
        assertEquals(bytes.size, forged.text?.toByteArray(Charsets.UTF_8)?.size)
        assertEquals(bytes.toList(), forged.text?.toByteArray(Charsets.UTF_8)?.toList())
    }

    @Test fun missingZeroMalformedAndAmbiguousAreRejected() {
        val text = gea.readText(Charsets.UTF_8)
        val missing = Ek99491Symbols.forgeFromCalibration(text.lines().filter { !it.startsWith("init_cred ") }.joinToString("\n"), emptySet())
        assertNull(missing.text)
        assertEquals(listOf("init_cred"), missing.missing)

        val amb = Ek99491Symbols.forgeFromCalibration(text, setOf("init_cred"))
        assertNull(amb.text)
        assertEquals(listOf("init_cred"), amb.ambiguous)

        val dup = Ek99491Symbols.forgeFromCalibration(text + text.lineSequence().first { it.startsWith("init_cred ") } + "\n", emptySet())
        assertNull(dup.text)
        assertTrue("init_cred" in dup.ambiguous)

        val zero = Ek99491Symbols.forgeFromCalibration(text.replaceFirst(Regex("(?m)^init_cred 0x[0-9a-f]+$"), "init_cred 0x0"), emptySet())
        assertNull(zero.text)
        assertTrue(zero.invalid)

        val malformed = Ek99491Symbols.forgeFromCalibration(text + "not a canonical symbol row\n", emptySet())
        assertNull(malformed.text)
        assertTrue(malformed.invalid)
    }

    @Test fun rawSymbolPlanIsStructurallyUnsupportedForEveryRelease() {
        // 9.624: fail-closed. Neither a former built-in release nor any imported/calibrated
        // symbol evidence may produce a stageable plan.
        val releases = listOf(
            "", "   ", "6.1.157-android14-11-g17aaa32c57d4",
            "6.1.128-android14-11-g52c266270871", "6.1.128-android14-11-gdb3dc12cc397",
            "6.1.157-android14-11-g08de1e2b38ba", "6.1.157-android14-11-g2646292297b1",
            "6.1.157-android14-11-g3306a328b7be", "6.1.157-android14-11-g8ad5c88ab453",
            "6.1.157-android14-11-gaaa383620ebf", Ek99491Symbols.CALIBRATED_RELEASE,
            "6.6.127-android15-11-g893e", "6.1.157-android14-11-g17aaa32c57d4-abogki999",
            " 6.12.58-android16-6-g142ddad31e60-abogki576095858-4k ",
        )
        for (rel in releases) {
            val plan = Ek99491Symbols.planFor(rel)
            assertEquals(rel.trim(), plan.release)
            assertEquals(Ek99491Symbols.REASON_STRUCTURALLY_UNSUPPORTED, plan.reason)
            assertTrue(Ek99491Symbols.label(plan).contains("结构上不支持"))
        }
        assertNotNull(Ek99491Symbols.REQUIRED.firstOrNull { it == "init_cred" })
    }
}
