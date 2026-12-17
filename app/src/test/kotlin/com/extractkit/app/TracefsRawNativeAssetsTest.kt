package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/** 9.619: branded native assets, supplied LKM, and eight complete 244-symbol relocation tables. */
class TracefsRawNativeAssetsTest {
    private val root = File("src/main/assets/payload/ek99491tracefsraw")
    private val expected = mapOf(
        "6.1.128-android14-11-g52c266270871" to "9e9119d697d28f79146054a9e70bbb514bf0f066f74583fd43a9cbcba4796ff3",
        "6.1.128-android14-11-gdb3dc12cc397" to "ba63d1bd19561ba74f5d25359ca03126a494101b921ac2d7b7efc8977833f039",
        "6.1.157-android14-11-g08de1e2b38ba" to "a9754ebb07d285586ae140ac310db52a6c32b304fe6f4e81af408f68a7431698",
        "6.1.157-android14-11-g2646292297b1" to "579460a47f465b47da48d233abbbce5dbda5491f147e62371d36155378a91206",
        "6.1.157-android14-11-g3306a328b7be" to "5fb17e0e1d9ddad5b38f768788d8a3d564dce50294e5f7177810cae4e9ca48ba",
        "6.1.157-android14-11-g8ad5c88ab453" to "402d8375c5d5d2a5fd67439aee4bea97c83c68bf0562297481468cbc4da3af1b",
        "6.1.157-android14-11-gaaa383620ebf" to "13573d382ed984580324fc7556a9d8cc28f40810a86919b65d6ea30304ef039b",
        "6.1.157-android14-11-g17aaa32c57d4" to "e1af31acf8ac3ea02b2af996bbc0e7f299ac88052b676a9f06cbf8697a5e280d",
        "6.1.157-android14-11-geea2a15bc40e" to "6ba2d88ea5f53aa65441213fa1acb0c77e04aa5e3c2cb5a3f30fc9acc359d1d1",
    )
    private fun hex(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    @Test fun noBuiltinRawReleaseIsAdvertisedOrSupported() {
        assumeTrue(root.isDirectory)
        // 9.624 fail-closed: the nine historical tables stay on disk as evidence, but none is
        // advertised as a runnable raw chain and nothing can match a release.
        assertTrue(Ek99491TracefsRaw.ENTRIES.isEmpty())
        for (rel in expected.keys) {
            assertEquals(null, Ek99491TracefsRaw.forKernel(rel))
            assertFalse(Ek99491TracefsRaw.supports(rel))
            assertFalse(Ek99491TracefsRaw.supports("$rel-abogkiTestSuffix"))
        }
        assertFalse(Ek99491TracefsRaw.supports("6.1.166-dirty"))
        assertFalse(Ek99491TracefsRaw.supports("6.6.127-android15-11-g893e"))
    }

    @Test fun everyReleaseHasItsOwn244SymbolOfficialTable() {
        assumeTrue(root.isDirectory)
        for ((rel, sha) in expected) {
            val f = File(root, "syms/ek99491_syms-" + rel + ".txt")
            assertTrue("missing table " + rel, f.isFile)
            val b = f.readBytes()
            assertEquals(sha, hex(b))
            val lines = b.toString(Charsets.UTF_8).lines().filter { it.isNotEmpty() }
            assertEquals(244, lines.size)
            assertEquals(244, lines.toSet().size)
            assertTrue(lines.any { it.startsWith("init_cred ") })
            assertTrue(lines.all { Regex("^[A-Za-z0-9_.]+ 0x[0-9a-f]{16}$").matches(it) })
        }
    }

    @Test fun nativeCoreIsPresentAndLegacyPayloadRemoved() {
        assumeTrue(root.isDirectory)
        val official = File(root, "ko/ek99491_kernel.ko")
        assertEquals(484200, official.length().toInt())
        assertEquals("47bca54a1312e160545e526aad6a76fe0f8e6748cc155cbdcae0344a22d4c10d", hex(official.readBytes()))
        assertEquals(896000, File(root, "ek_patch").length().toInt())
        assertEquals("a29ee73b715fc229cba522f38032bd622a81e7d8f9534a094ab72595fa48ddfd", hex(File(root, "ek_patch").readBytes()))
        assertEquals(442248, File(root, "ek99491_stage1.bin").length().toInt())
        assertEquals("5171d0664238de07b0b7b19ded53e97aed550eed54f4bcab4771e3751da80724", hex(File(root, "ek99491_stage1.bin").readBytes()))
        assertEquals(442248, File(root, "ek99491_stage2.bin").length().toInt())
        assertEquals("577cace1bd86d79003d734f9ceb698a6e78127899d1bba2f3fe4d8bae9f5be95", hex(File(root, "ek99491_stage2.bin").readBytes()))
        assertNotNull(root.listFiles()?.firstOrNull { it.name == "ek_root.sh" })
        assertNotNull(root.listFiles()?.firstOrNull { it.name == "ek99491_launcher.sh" })
        assertEquals(4990848, File(root, "ksud").length().toInt())
        val all = root.walkTopDown().filter { it.isFile }.map { it.name }.toSet()
        assertEquals(16, all.size)
        for (legacy in listOf("e99491", "exp125", "exp125.sh", "ko_patch", "root_stage.sh", "kernelsu-android14-6.1.ko")) assertFalse(legacy, all.contains(legacy))
        assertFalse(all.contains("ek99491tracefsraw_chain.sh"))
        assertFalse(all.contains("cve99235-125"))
        assertFalse(all.contains("ek53361"))
        assertFalse(all.contains("kernelsu.ko"))
    }
}
