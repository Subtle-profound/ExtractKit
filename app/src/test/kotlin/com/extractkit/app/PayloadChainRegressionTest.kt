package com.extractkit.app

import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Regression checks for the two log findings: stale 99235 engine and the lossy 99491 verdict. */
class PayloadChainRegressionTest {
    private fun bytes(path: String): ByteArray = File("src/main/$path").readBytes()
    private fun text(path: String): String = bytes(path).toString(Charsets.UTF_8)

    @Test fun bundled99235HarnessSupportsTheRootCommandBridgeWithoutAKo() {
        val bin = bytes("assets/payload/ek99235/ek99235")
        assertEquals(386640, bin.size)
        assertEquals(
            "afd57ec9d587ffa7eab70a0e62eb491ab983c2909ac1c3b2d5240cd58227f064",
            MessageDigest.getInstance("SHA-256").digest(bin).joinToString("") { "%02x".format(it) },
        )
        val literals = bin.toString(Charsets.ISO_8859_1)
        assertTrue(literals.contains("EK99235_CMD is required"))
        assertTrue(literals.contains("exec /system/bin/sh as uid "))
        assertTrue(literals.contains(" (SELinux permissive)"))
        assertFalse("载荷不得再自行装载 KO", literals.contains("finit_module"))
        assertFalse("载荷不得残留旧 cmd 协议", literals.contains("cmd status="))
        val wrapper = text("assets/payload/ek99235/ek99235_chain.sh")
        assertTrue(wrapper.contains("export CVE99235_MODE=cmd"))
        assertTrue(wrapper.contains("export CVE99235_CMD=\"sh \$STAGE\""))
        assertTrue(wrapper.contains("export CVE99235_PROFILE=\"\$PROF\""))
        assertTrue(wrapper.contains("KREL=\$(uname -r 2>/dev/null)"))
        assertTrue(wrapper.contains("export CVE99235_RELEASE=\"\$KREL\""))
        assertTrue(wrapper.contains("EK99235_RESULT=FAIL why=no_kernel_release"))
    }

    @Test fun liveModuleAloneNeverCertifies99235AndOnlyTheUnifiedFinalizerDoes() {
        val wrapper = text("assets/payload/ek99235/ek99235_chain.sh")
        val code = wrapper.lineSequence().filterNot { it.trimStart().startsWith("#") }.joinToString("\n")
        // m01483 最终口径：/proc/modules 有管理器模块或命中 [+] ksu ready 即成功；
        // 但单凭 already_live/旧标记不短路三步骤，模块观测只可作为最后一步的补充证据。
        assertFalse(code.contains("module_live"))
        assertFalse(code.contains("already_live"))
        assertTrue(code.contains("grep -qE '^(kernelsu|ksu|ksud|kernelsu_lkm|ksu_)"))

        assertTrue(wrapper.contains("export EXTRACTKIT_LOADER=\"\${EK99235_LOADER:-lateload}\""))
        assertTrue("loader 只允许 kopatch|lateload", wrapper.contains("kopatch|lateload) ;; *) echo \"EK99235_RESULT=FAIL why=bad_loader\""))
        assertTrue(wrapper.contains("export EK_FINALIZE_SH=\"\$STAGE\""))
        assertTrue("注册开关只由 finalizer 设置", wrapper.contains("unset EXTRACTKIT_REGISTER_ONLY EXTRACTKIT_ENFORCE_PATH EXTRACTKIT_PROBE_ONLY"))
        assertTrue(wrapper.contains("export CVE99235_CMD=\"sh \$STAGE\""))
        assertTrue("根窗口证据：harness 在 uid0+permissive 下 exec CMD", wrapper.contains("grep -qE '^exec /system/bin/sh as uid 0 \\(SELinux permissive\\)' \"\$D/harness.log\""))
        assertTrue("注册证据：finalizer 唯一 OK 行逐字匹配", wrapper.contains("grep -qxF \"EK_FINALIZE=OK mode=\$LOADER mgr=\$MGR enforce=1 registered=verified\" \"\$D/harness.log\""))
        assertTrue("只有两条证据同时成立才 OK", wrapper.contains("if [ \"\$_root\" = 1 ] && [ \"\$_fin\" = 1 ]; then"))
        assertTrue(wrapper.contains("echo \"EK99235_RESULT=OK ok=1 uid=0 enforce=1 registered=verified loader=\$LOADER mgr=\$MGR harness_rc=\$HRC\""))
        assertTrue(wrapper.contains("echo \"EK99235_RESULT=FAIL ok=0 why=strong_evidence_missing root=\$_root finalize=\$_fin module=\$_mod harness_rc=\$HRC\""))
        assertFalse(wrapper.contains("uid=0 euid=0 (fake cred active)"))
        assertFalse(wrapper.contains("cmd status=Ok"))
        assertFalse(wrapper.contains("mgr_registered"))
        assertTrue("管理器的包名只作为参数传入收尾", wrapper.contains("export EXTRACTKIT_MGR=\"\${EK99235_MGR:-com.sukisu.ultra}\""))
        // 展示层解析器仍须拒绝 root=0 的自报，不得把 mgr_loaded 当注册。
        val layers = ChainVerdict.parse("OK mgr_loaded=1 root=0 mgr=unverified reg= via=ksu_stage")
        assertFalse(layers.root)
    }

    @Test fun tracefsVerdictComesFromTheObservedStreamNotASecondDeadBinder() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        assertTrue(source.contains("markers = listOf(\"[+] ksu ready\")"))
        // 只认 stream 的最终成功：marker 命中即可，驻留与尾部失败串不再否决成功。
        assertTrue(source.contains("val late = res.ok && res.marker == \"[+] ksu ready\""))
        assertFalse(source.contains("!res.timedOut && !res.parked"))
        assertFalse(source.contains("[+] ksu ready' \" + runLog"))
        assertFalse(source.contains("val lateLines = one("))
        assertTrue(source.contains("streamOutcomeOk(marker, clean, failed, fatal, parked)"))
    }

    @Test fun tracefsChainFailMarkersExistInThePinnedPayload() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val bin = bytes("assets/payload/ek99491tracefs/ek99491tracefs-6.6").toString(Charsets.ISO_8859_1)
        val line = source.lineSequence().first { it.contains("failMarkers = listOf(") && it.contains("PARKED (reboot required)") }
        for (m in listOf("[-] cred leak failed", "PARKED (reboot required)", "SIGCLEAR=failed", "[-] ksu: sig_enforce clear failed", "[-] ksu: permissive window failed", "[-] ksu: finalizer missing", "[-] ksu: finalize failed", "[-] ksu: finalizer did not complete")) {
            assertTrue("payload lacks $m", bin.contains(m))
            assertTrue("failMarkers lacks $m", line.contains("\"$m\""))
        }
        // 私有 direct-vals 写节奏的失败串不属于恢复后的上游引擎。
        for (m in listOf("real uid did not become zero", "exec capability boundary incomplete", "exec ambient not zero", "finalizer handoff failed", "permissive window not proven", "direct vals path")) {
            assertFalse("stale private marker $m remains in the payload", bin.contains(m))
            assertFalse("stale private marker $m remains in failMarkers", line.contains("\"$m\""))
        }
    }

    @Test fun tracefsPayloadNeverAbortsOnRemovedInlineSymsCheck() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val exp = File("../payload/src/ek99491/exp.c").readText()
        for (upstream in listOf("static int pchain_first(", "static int oracle_free_alloc(", "static int uchain_re(", "static int nt_write(", "static int run_tracefs(", "getenv(\"EK_FINALIZE_SH\")")) {
            assertTrue("restored engine lacks $upstream", exp.contains(upstream))
        }
        assertFalse("local private direct-vals writer remains", exp.contains("direct_uaf_write_ex"))
        assertFalse("local private direct-vals allocator remains", exp.contains("build_direct_uaf"))
        assertFalse("local ambient-cap workaround remains", exp.contains("arm_ambient_for_exec"))
        assertFalse("local handoff stub remains", File("../payload/src/ek99491/handoff.c").exists())
        val chainIdx = source.lineSequence().indexOfFirst { it.contains("val chainCmd =") && it.contains("set -o pipefail") }
        val chain = source.lineSequence().drop(chainIdx).take(2).joinToString(" ")
        assertTrue("99491 pipeline lost pipefail", chain.contains("set -o pipefail; cd /data/local/tmp && env "))
        assertTrue("restored upstream engine must receive the EK_FINALIZE_SH variable name it actually reads", source.contains("\" EK_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh\" +"))
        assertTrue("restored upstream engine must run explicit tracefs mode", chain.contains("--mode tracefs --ksu --syms "))
        assertTrue("restored engine needs its explicit full symbol table", chain.contains("--ksu --syms "))
        assertTrue("upstream sigclear consumes the CLI symbol path", exp.contains("o->syms_path") && exp.contains("--syms PATH"))
        assertTrue("host deploys the same pinned symbol table passed to --syms", exp.contains("static int run_tracefs(") && source.contains("--syms \" + Ek53361.shSingleQuote(ksymsPath)"))
        assertTrue("finalizer marker check is missing", source.contains("""val finSeen = one("grep -cxF " + Ek53361.shSingleQuote(finLine)"""))
    }

    @Test fun tracefsLeakDescriptorAcceptsSignedNegativeWords() {
        val exp = File("../payload/src/ek99491/exp.c").readText()
        val bin = bytes("assets/payload/ek99491tracefs/ek99491tracefs-6.6").toString(Charsets.ISO_8859_1)
        // tracefs non-mainline：泄漏后由 fork 的 pchain/uchain 把 cred/caps 写到目标，并以子进程读回验证。
        for (upstream in listOf("pchain_first(&pa", "uchain_re(&cp", "oracle_free_alloc(", "nt_write(", "child ids zeroed", "cred writes did not land", "abort_armed_and_park(", "park_holder();")) {
            assertTrue("restored exp lacks upstream state machine: $upstream", exp.contains(upstream))
        }
        for (marker in listOf("PARKED (reboot required)", "child ids zeroed", "[-] cred leak failed", "oracle miss; verified fallback burst", "SIGCLEAR=off_primitive")) {
            assertTrue("upstream ELF lacks $marker", bin.contains(marker))
        }
        for (private in listOf("direct_uaf_write_ex", "build_direct_uaf", "arm_ambient_for_exec", "g_pair_cred", "--verify=sysfs0", "direct vals path")) {
            assertFalse("private implementation remains: $private", exp.contains(private) || bin.contains(private))
        }
    }

    @Test fun restoredUpstreamPayloadMatchesPinnedSourceAndFinalizerBoundary() {
        val source = text("kotlin/com/extractkit/app/PayloadCatalog.kt")
        val engine = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val bin = bytes("assets/payload/ek99491tracefs/ek99491tracefs-6.6")
        assertEquals(131704, bin.size)
        assertTrue("ExtractEngine WACOM_SIZE must equal the pinned asset size", engine.contains("private const val WACOM_SIZE = " + bin.size))
        assertEquals("e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170", MessageDigest.getInstance("SHA-256").digest(bin).joinToString("") { "%02x".format(it) })
        val exp = File("../payload/src/ek99491/exp.c").readText()
        val literals = bin.toString(Charsets.ISO_8859_1)
        for (s in listOf("[+] ksu ready", "EK_FINALIZE_SH", "SIGCLEAR=off_primitive", "PARKED (reboot required)", "[-] cred leak failed", "[-] ksu: finalizer did not complete", "child ids zeroed", "--mode=tracefs", "oracle miss; verified fallback burst")) {
            assertTrue("restored upstream payload lacks $s", literals.contains(s))
        }
        for (s in listOf("EXTRACTKIT_FINALIZE_SH", "verify=sysfs0", "direct vals path", "real uid did not become zero", "permissive window not proven", "completing exec bounding set", "exec ambient not zero", "exec capability boundary incomplete")) {
            assertFalse("forbidden legacy marker in payload: $s", literals.contains(s))
        }
        assertTrue("sig_enforce address must come from the upstream CLI symbol table", exp.contains("o->syms_path") && exp.contains("CVE99491_SYMS"))
        val klook = File("../payload/src/common/ksyms_lookup.h").readText()
        assertTrue("proc kallsyms is the relocated fallback", klook.contains("\"/proc/kallsyms\""))
        assertTrue("common lookup accepts the deployed full table", klook.contains("getenv(\"EXTRACTKIT_SYMS\")"))
        assertTrue("three-object upstream engine exposes finalizer boundary", exp.contains("getenv(\"EK_FINALIZE_SH\")"))
        assertTrue("upstream tracefs run must exist", exp.contains("static int run_tracefs("))
        assertTrue("upstream pchain must exist", exp.contains("pchain_first("))
        assertTrue("upstream uchain must exist", exp.contains("uchain_re("))
        assertTrue("upstream oracle must verify reclaimed pages", exp.contains("oracle_free_alloc("))
        for (private in listOf("direct_uaf_write_ex", "build_direct_uaf", "arm_ambient_for_exec", "g_pair_cred")) {
            assertFalse("private code must be gone: $private", exp.contains(private))
        }
        assertTrue("asset catalog must carry the rebuilt hash", source.contains("e9d6d715f0a4a8edf00e0e8941e9d68ac543b26500b9953fe3bcea7f771e3170"))
    }

    @Test fun wacomManagerCliIsResolvedPerRunAndShellQuoted() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val patch = source.substringAfter("private fun patchProfileText").substringBefore("private fun deployProfile")
        assertTrue(patch.contains("mgrCliPath = null"))
        assertFalse(patch.contains("if (mgrCliPath == null)"))
        assertTrue(patch.contains("SAFE_LIB_NAME.matches(name)"))
        assertTrue(source.contains("if (!SAFE_LIB_NAME.matches(so) || so.toByteArray(Charsets.UTF_8).size > 127)"))
        assertTrue(source.contains("val qCli = Ek53361.shSingleQuote(cliPath)"))
        // 9.7xx: 工作区门从「ls -ld / rm -rf / mkdir / 再看一次」五次往返收成一条幂等命令。
        assertTrue(source.contains("val dirProbe = one("))
        assertTrue(source.contains("chain workdir and fallback are both unavailable"))
        // 9.7xx: staging 从「命令链里 ls 一次 + 事后另发 ls -l 一次」改成 STAGED_OK 哨兵并可硬早退。
        assertTrue(source.contains("&& echo STAGED_OK || echo STAGED_FAIL"))
        assertTrue(source.contains("\"WACOM_STAGE\""))
    }

    @Test fun ek53361ReaderErrorCannotCountAsCleanEof() {
        val source = text("kotlin/com/extractkit/app/Ek53361.kt")
        assertTrue(source.contains("readError.set(t.toString())"))
        assertTrue(source.contains("val cleanEof = eof && readError.get() == null"))
        assertTrue(source.contains("if (cleanEof) cleanupQuietly { session.close() } else cleanupQuietly { session.terminate() }"))
        assertTrue(source.contains("val ok = layers.ok"))
        assertFalse(source.contains("val ok = layers.root"))
    }
}
