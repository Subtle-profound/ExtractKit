package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** 官方 YuKongA/CVE-2026-98260 接入契约：官方 timer 提权，ExtractKit 只保留统一 finalizer 边界。 */
class DynAdaptTest {
    private fun payload() = listOf(File("src/main/assets/payload/ek98260"), File("app/src/main/assets/payload/ek98260")).first { it.isDirectory }
    private fun src() = listOf(File("payload/src/ek98260"), File("../payload/src/ek98260")).first { it.isDirectory }

    @Test fun `bundled source is the official timer with every compiled kbuild`() {
        val s = src()
        assertTrue(File(s, "timer.c").isFile)
        assertTrue(File(s, "LICENSE").readText().startsWith("MIT License"))
        val idx = File(s, "kbuilds.h").readText()
        val headers = Regex("#include \\\"kbuilds/([^\\\"]+)\\\"").findAll(idx).map { it.groupValues[1] }.toList()
        assertEquals(Ek98260Runner.SUPPORTED.map { "$it.h" }.toSet(), headers.toSet())
        assertEquals(22, headers.size)
        for (h in headers) {
            val f = File(s, "kbuilds/$h")
            assertTrue("missing $h", f.isFile)
            assertTrue(f.readText().contains("kbuild_"))
        }
    }

    @Test fun `official source keeps fake root then hands only to ExtractKit finalizer`() {
        val t = File(src(), "timer.c").readText()
        assertTrue(t.contains("EXTRACTKIT_FINALIZE_SH"))
        assertTrue(t.contains("/sys/fs/selinux/enforce"))
        assertTrue(t.contains("[+] EK98260_ROOT_WINDOW uid=0 euid=0 enforce=0"))
        assertTrue(t.contains("execve(\"/system/bin/sh\", av, environ)"))
        assertTrue(t.contains("[+] plant%d slide=0x%llx"))
        assertTrue(t.contains("!getenv(\"EXTRACTKIT_FINALIZE_SH\") && write_ksu_script()"))
        assertFalse(t.contains("CVE98260_PROFILE"))
        assertTrue(t.indexOf("EK98260_ROOT_WINDOW") < t.indexOf("execve(\"/system/bin/sh\", av, environ)"))
    }

    @Test fun `kept assets are official timer prep and thin scripts only`() {
        val names = Ek98260Runner.BUNDLED_NAMES
        assertEquals(setOf("ek98260", "ek98260prep", "ek98260_common.sh", "ek98260_chain.sh"), names.toSet())
        val bin = File(payload(), "bin")
        assertEquals(setOf("ek98260", "ek98260prep"), bin.listFiles()!!.map { it.name }.toSet())
        assertTrue(File(bin, "ek98260").readBytes().take(4).toByteArray().contentEquals(byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())))
    }

    @Test fun `route selects loader but never loads module outside finalizer`() {
        val text = File(payload(), "scripts/ek98260_chain.sh").readText()
        assertTrue(text.contains("EXTRACTKIT_LOADER"))
        assertTrue(text.contains("case \"\$LMODE\" in kopatch|lateload"))
        assertTrue(text.contains("EXTRACTKIT_FINALIZE_SH"))
        assertTrue(text.contains("\"\$EXP\" fake"))
        assertTrue(text.contains("EK98260_ROOT_WINDOW uid=0 euid=0 enforce=0"))
        assertTrue(text.contains("EK_FINALIZE=OK mode=\$LMODE mgr=\$PKG enforce=1 registered=verified"))
        assertTrue(text.contains("fail finalize_unverified"))
        assertFalse(text.contains("finit_module"))
        assertFalse(text.contains("ksud --") || text.contains("ksud late-load"))
        assertFalse(text.contains("CVE98260_PROFILE"))
        assertFalse(File(src(), "timer.c").readText().contains("finit_module"))
    }
}