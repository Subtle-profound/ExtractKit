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
        assertEquals(395096, bin.size)
        assertEquals(
            "9e23e02842b951479272b1ca52633e9967d4c2e42c1b81fcc86ce0e37c4ea621",
            MessageDigest.getInstance("SHA-256").digest(bin).joinToString("") { "%02x".format(it) },
        )
        val literals = bin.toString(Charsets.ISO_8859_1)
        assertTrue(literals.contains("CVE99235_MODE=cmd needs CVE99235_CMD"))
        assertTrue(literals.contains("cmd status="))
        val wrapper = text("assets/payload/ek99235/ek99235_chain.sh")
        assertTrue(wrapper.contains("export CVE99235_MODE=cmd"))
        assertTrue(wrapper.contains("export CVE99235_CMD=\"sh \$STAGE\""))
        assertTrue(wrapper.contains("export CVE99235_PROFILE=\"\$PROF\""))
        assertTrue(wrapper.contains("KREL=\$(uname -r 2>/dev/null)"))
        assertTrue(wrapper.contains("export CVE99235_RELEASE=\"\$KREL\""))
        assertTrue(wrapper.contains("EK99235_RESULT=FAIL why=no_kernel_release"))
    }

    @Test fun liveModuleAloneCertifies99235WithoutRootCmdOrRegistration() {
        val wrapper = text("assets/payload/ek99235/ek99235_chain.sh")
        // The shell predicate has the same ksud/kernelsu module names as the Kotlin verdict.
        assertTrue(wrapper.contains("module_live() { grep -Eq '^(kernelsu|ksu|ksud|kernelsu_lkm|kernelsu_[^ ]+|ksu_[^ ]+) ' /proc/modules 2>/dev/null; }"))
        // A module already present is enough even before kaslr, harness or manager work.
        assertTrue(wrapper.contains("if module_live; then\n  echo \"EK99235_RESULT=OK module_live=1 via=proc_modules already_live=1\""))
        val verdict = wrapper
        assertTrue("成功必须同时满足统一收尾 OK 与模块 live", verdict.contains("if grep -q \"^EK_FINALIZE=OK\" \"\$D/harness.log\" 2>/dev/null && module_live; then\n  echo \"EK99235_RESULT=OK module_live=1 via=proc_modules\""))
        assertTrue(verdict.contains("EK99235_RESULT=FAIL module_live=0 harness_rc=\$HRC"))
        assertTrue(wrapper.contains("export EXTRACTKIT_LOADER="))
        assertTrue(wrapper.contains("ek_finalize.sh"))
        // The explanatory comment may name retired markers; no command may still gate on them.
        assertFalse(verdict.contains("^KSU_LOADED$"))
        assertTrue("管理器的包名只作为参数传入收尾", wrapper.contains("export EXTRACTKIT_MGR=\"\${EK99235_MGR:-com.sukisu.ultra}\""))
        assertFalse(verdict.contains("grep -c"))
        assertFalse(wrapper.contains("uid=0 euid=0 (fake cred active)"))
        assertFalse(wrapper.contains("cmd status=Ok"))
        assertFalse(wrapper.contains("mgr_registered"))
        // The display parser may describe an older harness line; it is not the run verdict.
        val layers = ChainVerdict.parse("OK mgr_loaded=1 root=0 mgr=unverified reg= via=ksu_stage")
        assertFalse(layers.root)
    }

    @Test fun tracefsVerdictComesFromTheObservedStreamNotASecondDeadBinder() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        assertTrue(source.contains("markers = listOf(\"[+] ksu ready\")"))
        // 只认 stream 的最终成功：marker 之外还要求 ok（clean 收尾、无失败证据）、未超时、未 parked。
        assertTrue(source.contains("val late = res.ok && res.marker == \"[+] ksu ready\" && res.failed == null && !res.fatal &&"))
        assertTrue(source.contains("!res.timedOut && !res.parked"))
        assertFalse(source.contains("[+] ksu ready' \" + runLog"))
        assertFalse(source.contains("val lateLines = one("))
        assertTrue(source.contains("streamOutcomeOk(marker, clean, failed, fatal, parked)"))
    }

    @Test fun tracefsChainFailMarkersExistInThePinnedPayload() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val bin = bytes("assets/payload/ek99491tracefs/ek99491tracefs-6.6").toString(Charsets.ISO_8859_1)
        val line = source.lineSequence().first { it.contains("failMarkers = listOf(") && it.contains("[-] ksu:") }
        for (m in listOf("PARKED", "[-] oracle miss", "[-] ksu: ", "real_cred did not take the forged cred", "already ran a fire run")) {
            assertTrue("payload lacks $m", bin.contains(m))
            assertTrue("failMarkers lacks $m", line.contains("\"$m\""))
        }
        // 旧标记在 wacom 载荷里根本不存在，等于从未起作用。
        assertFalse(line.contains("[-] forged cred"))
        assertFalse(line.contains("[-] selinux"))
    }

    @Test fun wacomManagerCliIsResolvedPerRunAndShellQuoted() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val patch = source.substringAfter("private fun patchProfileText").substringBefore("private fun deployProfile")
        assertTrue(patch.contains("mgrCliPath = null"))
        assertFalse(patch.contains("if (mgrCliPath == null)"))
        assertTrue(patch.contains("SAFE_LIB_NAME.matches(name)"))
        assertTrue(source.contains("if (!SAFE_LIB_NAME.matches(so))"))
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
