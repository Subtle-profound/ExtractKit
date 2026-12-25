package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Ek98260RunnerTest {
    private val target = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
    private val root = listOf(File("src/main/assets/payload/ek98260"), File("app/src/main/assets/payload/ek98260")).first { it.isDirectory }

    @Test fun profilesAllowEveryKernelCompiledByOfficialTimer() {
        for (rel in Ek98260Runner.SUPPORTED) {
            assertEquals("ek98260-official", Ek98260Runner.profileFor(ChainKind.EK98260, rel))
        }
        assertEquals(30, Ek98260Runner.SUPPORTED.size)
        assertTrue(target in Ek98260Runner.SUPPORTED)
        assertNull(Ek98260Runner.profileFor(ChainKind.EK98260, "99.1-custom"))
        assertEquals("ek98260-official", Ek98260Runner.profileFor(ChainKind.EK98260, "5.15.194-android13-8-gd1cdcc28f0f7"))
        assertNull(Ek98260Runner.profileFor(ChainKind.EK98260, "5.15.999-custom"))
        assertNull(Ek98260Runner.profileFor(ChainKind.EK53361, target))
    }

    @Test fun everyBundledProfileIsStrictAndMatchesItsRelease() {
        val files = File(root, "profiles").listFiles().orEmpty().filter { it.isFile && it.name.endsWith(".profile") }
        assertEquals(30, files.size)
        assertEquals(Ek98260Runner.SUPPORTED.toSet(), files.map { Ek98260Profiles.parse(it.readBytes())!!.getValue("release") }.toSet())
        for (f in files) {
            val values = Ek98260Profiles.parse(f.readBytes())!!
            val rel = values.getValue("release")
            assertEquals(f.name, Ek98260Profiles.assetName(rel))
            assertTrue(Ek98260Profiles.validText(f.readText(), rel))
            assertTrue("static_timer_site" in Ek98260Profiles.parse(f.readBytes())!!)
        }
        assertFalse(File(root, "bin/ek98260").readBytes().decodeToString().contains("kbuild_table"))
        assertTrue(File(root, "scripts/ek98260_chain.sh").readText().contains("export EXTRACTKIT_98260_PROFILE"))
    }

    @Test fun everyRuntimeBinaryAndScriptIsPackagedUnderItsExactName() {
        for (name in Ek98260Runner.BINS) {
            val file = File(root, "bin/$name")
            assertTrue("missing bundled binary bin/$name", file.isFile && file.length() > 0)
        }
        for (name in Ek98260Runner.SCRIPTS) {
            val file = File(root, "scripts/$name")
            assertTrue("missing bundled script scripts/$name", file.isFile && file.length() > 0)
        }
    }

    @Test fun bundledShellScriptsUseLfLineEndings() {
        val assets = listOf(File("src/main/assets"), File("app/src/main/assets")).first { it.isDirectory }
        val scripts = assets.walkTopDown().filter { it.extension == "sh" }.toList()
        assertTrue(scripts.size >= 8)
        for (script in scripts) {
            val bytes = script.readBytes()
            assertTrue("empty script ${script.path}", bytes.isNotEmpty())
            assertFalse("CR byte in ${script.path}", bytes.any { it == 13.toByte() })
            val shebang = "#!/system/bin/sh\n".toByteArray()
            assertTrue("missing shell shebang ${script.path}", bytes.copyOfRange(0, shebang.size).contentEquals(shebang))
        }
    }

    @Test fun everySupportedReleaseResolvesToItsBundledFullSymbolTable() {
        val assets = listOf(File("src/main/assets"), File("app/src/main/assets")).first { it.isDirectory }
        for (rel in Ek98260Runner.SUPPORTED) {
            val name = Ek98260Runner.symsName(rel)
            assertTrue("no full syms mapping for $rel", name != null)
            val f = File(assets, "payload/ksyms/$name")
            assertTrue("missing bundled full table ${f.path}", f.isFile)
            assertTrue("full table too small for $rel", f.length() > 4_000_000L)
        }
        assertEquals("ek-g3cb4124251e1.ksyms", Ek98260Runner.symsName("6.1.157-android14-11-maybe-dirty"))
        assertNull(Ek98260Runner.symsName("99.1-custom"))
    }

    @Test fun bundledRouteCarriesBothLoadersAndOnlyFinalizerLoads() {
        val route = File(root, "scripts/ek98260_chain.sh").readText()
        assertTrue(route.contains("EXTRACTKIT_LOADER"))
        assertTrue(route.contains("case \"\$LMODE\" in kopatch|lateload"))
        assertTrue(route.contains("EXTRACTKIT_FINALIZE_SH"))
        assertTrue(route.contains("ek_finalize.sh"))
        assertFalse(route.contains("finit_module"))
        assertFalse(route.contains("check_armed"))
        assertFalse(route.contains("already_fired_this_boot"))
        assertTrue(!File(root, "scripts/ek98260_common.sh").exists())
    }
}
