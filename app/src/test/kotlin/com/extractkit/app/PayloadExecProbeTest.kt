package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 9.643: sha256 正确不等于可执行；这里钉住 chmod 结果与 -x 的解析。 */
class PayloadExecProbeTest {
    private val path = "/data/local/tmp/extract-kit/ek99491tracefs"

    @Test
    fun cachedFileWithExecBitNeedsNoRedeploy() {
        val out = "-rwxr-xr-x 1 shell shell u:object_r:shell_data_file:s0 127224 2026-12-16 $path\n" +
            "EK_CHMOD=0\nEK_EXEC=0\n"
        val status = PayloadExecProbe.parse(out)
        assertTrue(status.executable)
        assertEquals(0, status.chmodRc)
        assertTrue(status.stat.contains("shell_data_file"))
        assertEquals("", PayloadExecProbe.failureHint(status))
    }

    @Test
    fun permissionDeniedChmodIsNotExecutable() {
        val out = "chmod: $path: Operation not permitted\nEK_CHMOD=1\n" +
            "-rw-r--r-- 1 root root u:object_r:shell_data_file:s0 127224 2026-12-16 $path\nEK_EXEC=1\n"
        val status = PayloadExecProbe.parse(out)
        assertFalse(status.executable)
        assertEquals(1, status.chmodRc)
        assertTrue(status.stat.startsWith("-rw-r--r--"))
        assertTrue(PayloadExecProbe.failureHint(status).contains("chmod rc=1"))
    }

    @Test
    fun missingExecBitWithCleanChmodPointsAtNoexecOrSelinux() {
        val status = PayloadExecProbe.parse("EK_CHMOD=0\n-rw-r--r-- 1 shell shell u:object_r:shell_data_file:s0 1 x\nEK_EXEC=1\n")
        assertFalse(status.executable)
        assertTrue(PayloadExecProbe.failureHint(status).contains("noexec/SELinux"))
    }

    @Test
    fun missingMarkerIsNeverExecutable() {
        assertFalse(PayloadExecProbe.parse("").executable)
        assertFalse(PayloadExecProbe.parse("EK_EXEC=garbage").executable)
    }

    @Test
    fun onlyLaunchExitCodesStopMainChain() {
        assertTrue(PayloadExecProbe.isLaunchFailure(126))
        assertTrue(PayloadExecProbe.isLaunchFailure(127))
        assertFalse(PayloadExecProbe.isLaunchFailure(0))
        assertFalse(PayloadExecProbe.isLaunchFailure(1))
        assertFalse(PayloadExecProbe.isLaunchFailure(null))
    }

    @Test
    fun repairCommandQuotesPathAndReportsFreshExitCodes() {
        val command = PayloadExecProbe.repairCommand("/tmp/a b'c")
        assertTrue(command.startsWith("chmod 0755 '/tmp/a b'\\''c' 2>&1"))
        assertTrue(command.contains("echo EK_CHMOD=\$?"))
        assertTrue(command.contains("test -x " ) && command.contains("echo EK_EXEC=\$?"))
        assertTrue(command.contains("ls -ldZ"))
    }
}
