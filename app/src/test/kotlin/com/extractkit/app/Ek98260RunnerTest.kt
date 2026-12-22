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
        assertEquals(22, Ek98260Runner.SUPPORTED.size)
        assertTrue(target in Ek98260Runner.SUPPORTED)
        assertNull(Ek98260Runner.profileFor(ChainKind.EK98260, "99.1-custom"))
        assertNull(Ek98260Runner.profileFor(ChainKind.EK98260, "5.15.194-android13-8-gd1cdcc28f0f7"))
        assertNull(Ek98260Runner.profileFor(ChainKind.EK53361, target))
    }

    @Test fun supportedReleasesMatchVendoredOfficialKbuildHeaders() {
        val src = listOf(File("payload/src/ek98260"), File("../payload/src/ek98260")).first { it.isDirectory }
        val headers = File(src, "kbuilds.h").readText()
        val r = Regex("#include \\\"kbuilds/([^\\\"]+)\\\"").findAll(headers).map { it.groupValues[1] }.toList()
        assertEquals(Ek98260Runner.SUPPORTED.map { "$it.h" }.toSet(), r.toSet())
        for (h in r) assertTrue("missing official header $h", File(src, "kbuilds/$h").isFile)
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

    @Test fun bundledRouteCarriesBothLoadersAndOnlyFinalizerLoads() {
        val route = File(root, "scripts/ek98260_chain.sh").readText()
        assertTrue(route.contains("EXTRACTKIT_LOADER"))
        assertTrue(route.contains("case \"\$LMODE\" in kopatch|lateload"))
        assertTrue(route.contains("EXTRACTKIT_FINALIZE_SH"))
        assertTrue(route.contains("ek_finalize.sh"))
        assertFalse(route.contains("finit_module"))
        assertFalse(route.contains("check_armed"))
        assertFalse(route.contains("already_fired_this_boot"))
        assertTrue(File(root, "scripts/ek98260_common.sh").isFile)
    }
}
