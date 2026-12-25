package com.extractkit.app

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 9.769: 清场后不自动重建工作目录；六链的 sig_enforce 只在参数存在且非零时按动态地址清零。 */
class TmpAndSigclearPolicyTest {
    private fun src(path: String): String = File("src/main/kotlin/com/extractkit/app/" + path).readText(Charsets.UTF_8)
    private fun payload(path: String): String = File("../payload/src/" + path).readText(Charsets.UTF_8)
    private fun asset(path: String): String = File("src/main/assets/" + path).readText(Charsets.UTF_8)

    @Test fun userShellNeverRecreatesCleanedWorkDirAndFallsBack() {
        val s = src("ExtractUserService.kt")
        assertFalse("WORK_DIR must never be auto-created", s.contains("dir.mkdirs()") || s.contains("WORK_DIR.mkdirs"))
        val start = s.substringAfter("private fun resolveCwd").substringBefore("private fun startOnce")
        assertTrue(start.contains("if (preferred.isDirectory && preferred.canRead()) return requested"))
        assertTrue(start.contains("if (candidate == WORK_DIR) continue"))
        val once = s.substringAfter("private fun startOnce")
        assertTrue(once.contains("val cwd = resolveCwd(requestedCwd)"))
        assertTrue(once.contains("env[\"HOME\"] = if (usable) cwd else TMP_DIR"))
        val call = s.substringAfter("val process = startOnce(shell, cwd, command)").take(80)
        assertTrue(call.contains("goodCwd = resolveCwd(cwd)"))
    }

    @Test fun trackedAndTerminateWrappersOnlyRemoveEmptyPrivateDir() {
        val s = StreamLifecycle.trackedCommand("abc", "true")
        val rm = s.indexOf("rm -f \"\$EK_PID\" \"\$EK_TMP\" \"\$EK_PID.inner\"")
        val rd = s.indexOf("rmdir \"\$EK_DIR\" 2>/dev/null || :", rm)
        assertTrue(rm > 0 && rd > rm && rd < s.indexOf("exit \$EK_RC"))
        assertTrue("fallback must not leave a directory it created", s.contains("then rmdir \"\$EK_DIR\" 2>/dev/null; exec sh -c "))
        val t = StreamLifecycle.terminateCommand("abc")
        assertTrue(t.contains("ek_cleanup() { rm -f \"\$EK_PID\" \"\$EK_PID\".tmp.* 2>/dev/null; rmdir \"\$EK_DIR\" 2>/dev/null || :; }"))
        assertTrue(t.contains("ek_rmtmp() { rm -f \"\$EK_PID\".tmp.* 2>/dev/null; rmdir \"\$EK_DIR\" 2>/dev/null || :; }"))
        assertTrue(t.contains("then ek_rmtmp; rmdir \"\$EK_DIR\" 2>/dev/null || :; ek_emit \"result=no-pidfile\""))
    }

    @Test fun honorClearsSigEnforceDynamicallyOnlyWhenPresentAndOn() {
        val s = payload("ek143204-honor/hybrid_143466.c")
        val fn = s.substringAfter("static void h_self_clear_sig_enforce(void)").substringBefore("/* --------------- perf cred/task sample leak")
        assertTrue(s.contains("#include \"../common/ksyms_lookup.h\""))
        assertTrue(fn.indexOf("ek_sig_enforce_state(&st)") < fn.indexOf("if (st == 0)"))
        for (token in listOf("SIGCLEAR=skipped_absent", "SIGCLEAR=already_zero", "ek_sig_enforce_sysfs_try() == 0", "SIGCLEAR=skipped_no_symbol", "ek_runtime_target(\"sig_enforce\", g_slide, &target_ull)", "h_write32_verified((uint64_t)target_ull, 0, \"sig_enforce\")", "(uint32_t)v != 0", "ek_sig_enforce_state(&after) != 0 || after != 0", "SIGCLEAR=off_primitive readback=0")) assertTrue(token, fn.contains(token))
        val call = s.indexOf("h_self_clear_sig_enforce();")
        assertTrue(call > s.indexOf("h_verify_self_status(\"AFTER_SECCOMP\")"))
        assertTrue(call < s.indexOf("h_report_root_window();"))
        assertTrue(call < s.indexOf("h_launch_finalizer()"))
        assertFalse("symbol address must not be compiled in", Regex("0xffffff[89c][0-9a-fA-F]{5,}").containsMatchIn(fn))
        val bin = File("src/main/assets/payload/ek143204/uar-honor").readBytes().toString(Charsets.ISO_8859_1)
        assertTrue(bin.contains("SIGCLEAR=off_primitive readback=0"))
        assertTrue(bin.contains("sig_enforce"))
    }

    @Test fun cve97935ClearsOnlyLowWordAndVerifiesBothVenuesBeforeFinalizer() {
        val s = payload("ek97935/cve97935.c")
        val fn = s.substringAfter("static void self_clear_sig_enforce(uint64_t H)").substringBefore("static void cleanup_pre_uaf")
        assertTrue(s.contains("#include \"../common/ksyms_lookup.h\""))
        for (token in listOf("SIGCLEAR=skipped_absent", "SIGCLEAR=already_zero", "ek_sig_enforce_sysfs_try() == 0", "ek_runtime_target(\"sig_enforce\", (unsigned long long)g_slide,", "SIGCLEAR=skipped_no_symbol", "want = cur & 0xffffffff00000000ULL", "write_cred_field(H, target, want, \"sig_enforce\")", "(uint32_t)seen != 0", "ek_sig_enforce_state(&after) != 0 || after != 0", "SIGCLEAR=off_primitive readback=0")) assertTrue(token, fn.contains(token))
        val call = s.indexOf("self_clear_sig_enforce(H);")
        assertTrue(call > s.indexOf("EK97935_ROOT_WINDOW uid=0 euid=0 enforce=%d slide=0x%llx"))
        assertTrue(call < s.indexOf("(void)run_extractkit_finalizer();"))
        assertFalse("only an all-ones high-word mask is allowed", Regex("0xffffff[89c][0-9a-fA-F]{5,}").containsMatchIn(fn))
        val bin = File("src/main/assets/payload/ek97935/bin/ek97935").readBytes().toString(Charsets.ISO_8859_1)
        assertTrue(bin.contains("SIGCLEAR=off_primitive readback=0"))
        assertTrue(bin.contains("sig_enforce"))
    }

    @Test fun everyChainRetainsOptionalSigclearWithZeroSkip() {
        val sources = listOf(
            payload("ek98260/timer.c"),
            payload("ek99235/main.rs"),
            payload("ek143204/uar.c"),
            payload("ek99491/exp.c"),
            payload("ek143204-honor/hybrid_143466.c"),
            payload("ek97935/cve97935.c"),
        )
        for (s in sources) {
            assertTrue("must try the sysfs route", s.contains("sysfs"))
            assertTrue("must skip an already-zero parameter", s.contains("already_zero"))
            assertTrue("must skip an absent parameter", s.contains("skipped_absent"))
            assertTrue("must skip without a symbol", s.contains("skipped_no_symbol"))
            assertTrue("must read the parameter back", s.contains("readback=0"))
        }
        val post = asset("payload/ek53361/ek53361_post.sh")
        for (token in listOf("EK53361_SIGCLEAR=skipped_no_syms", "EK53361_SIGCLEAR=skipped_no_symbol", "EK53361_SIGCLEAR=skipped_absent", "EK53361_SIGCLEAR=already_zero", "EK53361_SIGCLEAR=off_primitive readback=0")) assertTrue(token, post.contains(token))
        assertTrue(post.contains("case \"\$_sv\" in 0|N|n) _sv=0 ;; esac"))
        assertTrue(post.contains("if [ \"\$_sv\" != 0 ]; then"))
        assertTrue(post.contains("exit 11"))
        val sc = payload("ek53361/src/sigclear.rs")
        assertTrue(sc.contains("lookup(&syms, \"sig_enforce\")"))
        assertTrue(sc.contains("lookup(&syms, \"uhid_device_add_worker\")"))
        assertTrue(sc.contains("p.sig_enforce_link = target;"))
        assertTrue(sc.contains("p.target_link = target;"))
        assertTrue(sc.contains("profile::set(p);"))
        assertTrue(sc.contains("crate::chain::chain2(&argv);"))
        assertFalse("sigclear engine must not embed a kernel address", Regex("0xffffff[89c][0-9a-fA-F]{5,}").containsMatchIn(sc))
    }
}
