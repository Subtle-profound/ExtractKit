package com.extractkit.app

import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 97935 接入的静态边界：精确 build、只到 root+permissive、唯一 finalizer、无旧装载代码。 */
class Ek97935AdaptationTest {
    private fun text(path: String): String = File("src/main/$path").readText(Charsets.UTF_8)
    private val release = "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"

    @Test fun builtInTablesCoverAllThirtyBootReleasesWithAnExactProfileAndFullSyms() {
        val dir = File("src/main/assets/payload/ek97935/profiles")
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".profile") }!!.sortedBy { it.name }
        assertEquals(30, files.size)
        val releases = mutableSetOf<String>()
        for (f in files) {
            val kv = f.readLines().filter { it.isNotBlank() && !it.startsWith("#") && it.contains('=') }
                .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
            assertEquals("档案不应重复键（空值会落入 cfg 的缺省路径）", kv.size, f.readLines().count { it.isNotBlank() && !it.startsWith("#") && it.contains('=') })
            val rel = kv.getValue("profile.kernel_release")
            assertTrue("release 重复: " + rel, releases.add(rel))
            val token = Ek97935Runner.tokenFor(rel)!!
            assertEquals("ek97935-g$token.profile", f.name)
            assertEquals("payload/ek97935/profiles/" + f.name, Ek97935Runner.profileFor(ChainKind.EK97935, rel))
            assertNull(Ek97935Runner.profileFor(ChainKind.EK53361, rel))
            val syms = Ek97935Runner.symsName(rel)!!
            assertEquals("ek-g$token.ksyms", syms)
            assertTrue("缺少全符号表 " + syms, File("src/main/assets/payload/ksyms/$syms").isFile)
            assertFalse(kv.keys.any { it.startsWith("manager.") || it.startsWith("module.") || it.startsWith("path.endgame") || it.startsWith("path.modules") || it == "path.kallsyms" || it == "path.ksyms" || it.startsWith("tuning.ksu") })
            assertEquals("0x10", kv["layout.hf.fn_ptr"])
            assertTrue(kv["layout.hf.fn_num"] == "0x38" || kv["layout.hf.fn_num"] == "0x0")
            assertEquals(kv["layout.cred.uid"], if (rel.contains("6.6.") || rel.contains("6.12.")) "0x8" else "0x4")
            if (rel.contains("5.15.")) {
                assertEquals("1", kv["value.hf.fn_is_pointer"])
                assertFalse(kv.getValue("symbol.hist_field_const").removePrefix("0x").trim('0').isEmpty())
            } else {
                assertEquals("0", kv["value.hf.fn_is_pointer"])
                assertEquals("3", kv["value.hf.fn_const"])
            }
        }
        assertEquals(releases.toSet(), Ek97935Runner.SUPPORTED.toSet())
        assertEquals(30, Ek97935Runner.SUPPORTED.size)
        assertTrue("5.15.194-android13-8-gd1cdcc28f0f7" in releases)
        assertTrue("6.1.157-android14-11-maybe-dirty" in releases)
        assertEquals("3cb4124251e1", Ek97935Runner.tokenFor("6.1.157-android14-11-maybe-dirty"))
        assertNull(Ek97935Runner.profileFor(ChainKind.EK97935, release + "-other"))
        assertNull(Ek97935Runner.profileFor(ChainKind.EK97935, "5.15.194-android13-8-gdeadbeef0000"))
        assertNull(Ek97935Runner.tokenFor("6.12.58-android16-6-gdeadbeef0000"))
    }

    @Test fun engineCarriesOnlyTheRootWindowAndExternalFinalizerBoundary() {
        val bin = File("src/main/assets/payload/ek97935/bin/ek97935").readBytes()
        assertEquals(2086984, bin.size)
        assertEquals("642d184d5b37a03a4accd87edfb492d70483d7a6d158a89b2a4d7be3506e73da", MessageDigest.getInstance("SHA-256").digest(bin).joinToString("") { "%02x".format(it) })
        val literals = bin.toString(Charsets.ISO_8859_1)
        for (required in listOf("EK97935_ROOT_WINDOW uid=0 euid=0 enforce=%d", "EK97935_HOLD", "EXTRACTKIT_FINALIZE_SH", "FINALIZER_FAIL")) assertTrue(required, literals.contains(required))
        for (forbidden in listOf("finit_module", "ksu_late_load", "resolve_manager", "LATE_LOAD_END", "--allow-shell", "/proc/modules", "endgame_result")) assertFalse(forbidden, literals.contains(forbidden))
        val src = File("../payload/src/ek97935/cve97935.c").readText(Charsets.UTF_8)
        assertTrue(src.contains("execl(\"/system/bin/sh\", \"sh\", fin, (char *)NULL)"))
        assertTrue(src.contains("EK97935_ENGINE_PARKED"))
        for (gone in listOf("endgame_child", "build_live_kallsyms", "resolve_manager", "ksu_late_load", "setup_view_ns", "module_live")) assertFalse(gone, src.contains(gone + "("))
        // 5.15 carries a function pointer (CFI jump table when present); 6.1+ carries fn_num.
        assertTrue(src.contains("if (hf_fn_is_pointer)"))
        assertTrue(src.contains("put_u64(h, f0_off + hf_fn_ptr, hf_fn_const_addr + g_slide)"))
        // Legacy cred writes whole aligned 64-bit words; vivo-only gate is skipped elsewhere.
        assertTrue(src.contains("cred_site_low21 == 0"))
        assertTrue(src.contains("cred_req_min == cred_req_max"))
        assertTrue(src.contains("access(cfg_str(\"path.hooks_defend_data\"), R_OK) != 0"))
    }

    @Test fun wrapperNeverLoadsOrRegistersAndSwitchesOnTheFinalizerVerdictAnywhereInTheLog() {
        val sh = text("assets/payload/ek97935/scripts/ek97935_chain.sh")
        val code = sh.lineSequence().filterNot { it.trimStart().startsWith("#") }.joinToString("\n")
        for (forbidden in listOf("finit_module", "insmod", "modprobe", "ksud", "late-load", "ksu_stage.sh", "setenforce ", "echo 1 >", "chmod 0666")) assertFalse(forbidden, code.contains(forbidden))
        assertTrue(code.contains("grep -qE '^EK_FINALIZE=(OK|FAIL) |^EK97935_HOLD |^FINALIZER_FAIL ' \"\$LOG\""))
        assertTrue(code.contains("^EK_FINALIZE=OK mode=(kopatch|lateload) mgr=[^ ]+ enforce=1 registered=verified$"))
        assertTrue(code.contains("EK97935_RESULT=FAIL why="))
        // 提权后引擎 euid=0；父 shell 是 uid=2000，kill -0 会 EPERM。只能由退出码完成标记判定退出。
        assertFalse("不能用 kill -0 探活 uid=0 的引擎", code.contains("kill -0 \"\$ENG\""))
        assertTrue(code.contains("( \"\$BIN\" \"\$PROFILE\" > \"\$LOG\" 2>&1; printf '%s\\n' \"\$?\" > \"\$RC_FILE.tmp\"; mv -f \"\$RC_FILE.tmp\" \"\$RC_FILE\" ) &"))
        assertTrue(code.contains("if [ -s \"\$RC_FILE\" ]; then"))
        assertTrue(code.contains("engine_rc=\${ENGINE_RC:-unknown}"))
        val runner = text("kotlin/com/extractkit/app/Ek97935Runner.kt")
        assertTrue(runner.contains("EXTRACTKIT_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh"))
        assertTrue(runner.contains("^EK_FINALIZE=OK mode=(kopatch|lateload) mgr=[^ ]+ enforce=1 registered=verified$"))
        assertTrue(runner.contains("val ok = verdictOk && !timedOut && failWhy.isEmpty()"))
        // The production launcher is Compose (GlassMainActivity -> GlassHome), not ui-rust.
        val sheets = text("kotlin/com/extractkit/app/GlassSheets.kt")
        val main = text("kotlin/com/extractkit/app/GlassMainActivity.kt")
        assertTrue(sheets.contains("\"CVE-2026-97935\""))
        assertFalse(sheets.contains("CVE-2026-97935 ·"))
        assertTrue(sheets.contains("useEk97935"))
        assertTrue(sheets.contains(".putBoolean(\"useEk97935\", ek97935)"))
        assertTrue(sheets.contains("!useEk97935"))
        assertTrue(main.contains("backendEk97935"))
        assertTrue(main.contains("ek97935 = backendEk97935"))
        assertTrue(runner.contains("MAYBE_TOKEN = \"3cb4124251e1\""))
    }
}
