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
        val verdict = wrapper.substringAfter("# 唯一成功认证").substringBefore("echo \"EK99235_STAGE_TAIL_BEGIN\"")
        assertTrue(verdict.contains("if module_live; then\n  echo \"EK99235_RESULT=OK module_live=1 via=proc_modules\""))
        assertTrue(verdict.contains("EK99235_RESULT=FAIL module_live=0 harness_rc=\$HRC"))
        assertFalse(verdict.contains("root_not_confirmed"))
        assertFalse(verdict.contains("ROOT"))
        assertFalse(verdict.contains("CMD_OK"))
        // The explanatory comment may name retired markers; no command may still gate on them.
        assertFalse(verdict.contains("^KSU_LOADED$"))
        assertFalse(verdict.contains("EK99235_MGR"))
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
}
