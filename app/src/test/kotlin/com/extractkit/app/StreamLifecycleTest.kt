package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.util.Random

/** 9.644: tracked 流生命周期的纯 JVM 契约测试（不依赖 Android/真机）。 */
class StreamLifecycleTest {

    private val id = "0123456789abcdef"

    // ------------------------------------------------------------ id / 路径 / 引用

    @Test fun newId_isSixteenLowerHex_andValid() {
        val a = StreamLifecycle.newId()
        assertEquals(16, a.length)
        assertTrue(a, StreamLifecycle.isValidId(a))
        assertNotEquals(a, StreamLifecycle.newId())
    }

    @Test fun newId_withSeed_isDeterministic() {
        assertEquals(StreamLifecycle.newId(Random(42)), StreamLifecycle.newId(Random(42)))
        assertEquals(16, StreamLifecycle.newId(Random(7)).length)
    }

    @Test fun isValidId_rejectsUppercaseWrongLengthAndInjection() {
        assertTrue(StreamLifecycle.isValidId("0000000000000000"))
        assertTrue(StreamLifecycle.isValidId("ffffffffffffffff"))
        assertFalse(StreamLifecycle.isValidId(""))
        assertFalse(StreamLifecycle.isValidId("0123456789ABCDEF"))
        assertFalse(StreamLifecycle.isValidId("0123456789abcde"))
        assertFalse(StreamLifecycle.isValidId("0123456789abcdef0"))
        assertFalse(StreamLifecycle.isValidId(id + ";rm -rf /"))
        assertFalse(StreamLifecycle.isValidId("../../etc/passwd"))
    }

    @Test fun pidFilePath_isUnderPrivateDir() {
        assertEquals("/data/local/tmp/extractkit_stream/$id.pid", StreamLifecycle.pidFilePath(id))
        assertTrue(StreamLifecycle.DIR.endsWith("/extractkit_stream"))
    }

    @Test fun quote_wrapsAndEscapesSingleQuotes() {
        assertEquals("''", StreamLifecycle.quote(""))
        assertEquals("'echo hi'", StreamLifecycle.quote("echo hi"))
        assertEquals("'a'\\''b'", StreamLifecycle.quote("a'b"))
        assertEquals("'$(rm -rf /)'", StreamLifecycle.quote("$(rm -rf /)"))
        assertEquals("'a'\\'''\\''b'", StreamLifecycle.quote("a''b"))
    }

    // ------------------------------------------------------------ pid 文件格式

    @Test fun formatAndParsePidFile_roundTrip() {
        val text = StreamLifecycle.formatPidFile(id, 1234, 1235, 1235, "boot-uuid-1", 111L, 222L)
        assertTrue(text.startsWith(StreamLifecycle.PID_MARKER + " "))
        val parsed = StreamLifecycle.parsePidFile(text + "\n")
        assertEquals(StreamLifecycle.PidFile(id, 1234, 1235, 1235, "boot-uuid-1", 111L, 222L), parsed)
    }

    @Test fun parsePidFile_acceptsMinimalLineWithSafeDefaults() {
        val parsed = StreamLifecycle.parsePidFile("\n  EKSTREAM1 id=$id wrapper=10 wstart=5  \n")
        assertNotNull(parsed)
        assertEquals(10, parsed!!.wrapperPid)
        assertEquals(0, parsed.childPid)
        assertEquals(0, parsed.childPgid)
        assertEquals("", parsed.bootId)
        assertEquals(5L, parsed.wrapperStart)
        assertEquals(-1L, parsed.childStart)
    }

    @Test fun parsePidFile_rejectsBadOrDangerousInput() {
        assertNull(StreamLifecycle.parsePidFile(""))
        assertNull(StreamLifecycle.parsePidFile("   \n  "))
        assertNull(StreamLifecycle.parsePidFile("garbage"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM2 id=$id wrapper=10 wstart=5"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM1 wrapper=10 wstart=5"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM1 id=$id wrapper=1 wstart=5"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM1 id=$id wrapper=abc wstart=5"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM1 id=$id wrapper=10 wstart=0"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM1 id=$id wrapper=10"))
        assertNull(StreamLifecycle.parsePidFile("EKSTREAM1 id=$id wrapper=10 wstart=-3"))
    }

    // ------------------------------------------------------------ trackedCommand

    @Test fun trackedCommand_setsUmaskPrivateDirAndIdPidFile() {
        val s = StreamLifecycle.trackedCommand(id, "echo hi")
        val ls = s.lines()
        assertEquals("umask 077", ls.first())
        assertTrue(s.contains("EK_ID='$id'"))
        assertTrue(s.contains("EK_DIR='" + StreamLifecycle.DIR + "'"))
        assertTrue(s.contains("EK_PID=\"\$EK_DIR/\$EK_ID.pid\""))
        assertTrue(s.contains("chmod 700"))
        assertTrue(s.contains("EKSTREAM1 id=\$EK_ID wrapper=\$\$ child=\$EK_CHILD"))
        assertTrue(s.contains("mv -f \"\$EK_TMP\" \"\$EK_PID\""))
        // 任何 printf/echo 输出都必须被重定向进 pid 临时文件，不能污染原命令 stdout/stderr
        for (l in ls) {
            val t = l.trimStart()
            if (t.startsWith("printf ") || t.startsWith("echo ")) {
                assertTrue("unexpected stdout write: " + l, t.contains("> \"\$EK_TMP\""))
            }
        }
        assertFalse(s.contains("EK_CHMOD"))
    }

    @Test fun trackedCommand_wrapsOriginalCommandVerbatimAndQuoted() {
        val cmd = "printf '%s\\n' out; printf err 1>&2; exit 7 # tail"
        val s = StreamLifecycle.trackedCommand(id, cmd)
        val q = StreamLifecycle.quote(cmd)
        // setsid 包装改为内层 sh 先写 $$ 再 exec 原命令（避免把 setsid 父进程当子进程）。
        assertTrue(s.contains("setsid sh -c 'echo \$\$ > \"\$1\"; exec sh -c \"\$2\"' sh \"\$EK_PID.inner\" " + q + " &"))
        assertTrue(s.contains("else sh -c " + q + " & fi"))
        // 目录/pid 文件不可写时退化为未跟踪直跑，仍然原样保留退出码
        assertTrue(s.contains("exec sh -c " + q + "; fi"))
        assertFalse(s.contains("exec " + cmd))
    }

    @Test fun trackedCommand_waitsForChildAndReturnsItsExitCode() {
        val s = StreamLifecycle.trackedCommand(id, "true")
        val waitIdx = s.indexOf("wait \"\$EK_CHILD\"")
        val rcIdx = s.indexOf("EK_RC=\$?")
        val exitIdx = s.indexOf("exit \$EK_RC")
        val rmIdx = s.indexOf("rm -f \"\$EK_PID\"")
        assertTrue(waitIdx > 0 && rcIdx > waitIdx && rmIdx > rcIdx && exitIdx > rmIdx)
        assertFalse(s.lines().any { it.trim() == "exit 0" })
    }

    @Test fun trackedCommand_quotesHostileCommand() {
        val hostile = "echo '); touch /tmp/pwned; echo ('"
        val s = StreamLifecycle.trackedCommand(id, hostile)
        assertTrue(s.contains(StreamLifecycle.quote(hostile)))
        assertFalse(s.contains("); touch /tmp/pwned; echo (" + " &"))
    }

    // ------------------------------------------------------------ terminateCommand

    @Test fun terminateCommand_usesQuotedIdAndGraceClamped() {
        val s = StreamLifecycle.terminateCommand(id)
        assertTrue(s.contains("EK_ID='$id'"))
        assertTrue(s.contains("EK_GRACE=2"))
        assertTrue(StreamLifecycle.terminateCommand(id, 7).contains("EK_GRACE=7"))
        assertTrue(StreamLifecycle.terminateCommand(id, -5).contains("EK_GRACE=0"))
        assertFalse(StreamLifecycle.terminateCommand(id).contains("EK_GRACE=-"))
    }

    @Test fun terminateCommand_sendsTermThenGraceThenKill() {
        val s = StreamLifecycle.terminateCommand(id)
        val idx = s.lines()
        val termPid = s.indexOf("kill -TERM \"\$pid\"")
        val graceSleep = s.indexOf("sleep \"\$EK_GRACE\"")
        val killPid = s.indexOf("kill -KILL \"\$pid\"")
        assertTrue("TERM before grace", termPid > 0 && termPid < graceSleep)
        assertTrue("grace before KILL", graceSleep < killPid && killPid > 0)
        val termGrp = s.indexOf("kill -TERM -- \"-\$GRP\"")
        val killGrp = s.indexOf("kill -KILL -- \"-\$GRP\"")
        assertTrue("group TERM before grace", termGrp > 0 && termGrp < graceSleep)
        assertTrue("group KILL after grace", graceSleep < killGrp && killGrp > termGrp)
        assertTrue(idx.isNotEmpty())
    }

    @Test fun terminateCommand_onlyKillsVerifiedPidTreeWithMatchingIdentity() {
        val s = StreamLifecycle.terminateCommand(id)
        // pid 文件身份：启动标记 + 唯一 id 前缀
        assertTrue(s.contains("case \"\$LINE\" in \"EKSTREAM1 id=\$EK_ID \"*) : ;; *) ek_emit \"result=pidfile-mismatch\"; exit 0 ;; esac"))
        // boot_id 变了就不认旧 pid
        assertTrue(s.contains("ek_emit \"result=stale-boot\""))
        // wrapper 需同时通过 starttime 与 cmdline 含唯一 id 校验
        assertTrue(s.contains("CMD=\$(tr '\\000' ' ' < \"/proc/\$W/cmdline\" 2>/dev/null)"))
        assertTrue(s.contains("case \"\$CMD\" in *\"\$EK_ID\"*) W_OK=1 ;; esac"))
        // child 需通过 starttime 校验
        assertTrue(s.contains("if [ -n \"\$C\" ] && [ -n \"\$CS\" ] && [ \"\$(ek_start \"\$C\")\" = \"\$CS\" ]; then C_OK=1; fi"))
        // 两个根都验不过：只清理，不杀
        assertTrue(s.contains("if [ \"\$W_OK\" = 0 ] && [ \"\$C_OK\" = 0 ]; then"))
        // 子孙树递归收集，TERM/KILL 前都核对 starttime
        assertTrue(s.contains("SNAP=\"\$SNAP \$cur:\$st\""))
        // TERM 循环每项 kill 前核对 starttime；KILL 循环先取当前 starttime 再与快照 want 比对
        val termChecks = s.lines().count { it.trim() == "[ \"\$(ek_start \"\$pid\")\" = \"\$want\" ] || continue" }
        assertEquals(1, termChecks)
        val killChecks = s.lines().count { it.trim() == "[ \"\$cur\" = \"\$want\" ] || continue" }
        assertEquals(1, killChecks)
        assertTrue(s.contains("cur=\$(ek_start \"\$pid\")") && s.contains("[ -n \"\$cur\" ] || continue"))
        // 进程组 kill 仅当已验证且 pgid==child 且不是自身进程组
        assertTrue(s.contains("if [ \"\$C_OK\" = 1 ] && [ -n \"\$G\" ] && [ \"\$G\" = \"\$C\" ] && [ \"\$G\" -gt 1 ] 2>/dev/null && [ \"\$G\" != \"\$MYPGRP\" ]; then GRP=\"\$G\"; fi"))
        // 永不向 1/init 或自身 terminate shell 发信号
        val guards = s.lines().count { it.trim().contains("[ \"\$pid\" -le 1 ] 2>/dev/null || [ \"\$pid\" = \"\$MYPID\" ]") }
        assertEquals(2, guards)
        assertFalse(s.contains("killall"))
        assertFalse(s.contains("pkill"))
    }

    @Test fun terminateCommand_logsFailureAndKeepsPidFileWhenCleanupFails() {
        val s = StreamLifecycle.terminateCommand(id)
        assertTrue(s.contains("ek_fail \"\$pid\""))
        assertTrue(s.contains("ek_fail \"g\$GRP\""))
        assertTrue(s.contains("if [ \"\$FAIL_N\" = 0 ]; then ek_cleanup; fi"))
        assertTrue(s.contains("ek_emit \"result=done wok=\$W_OK cok=\$C_OK roots=\$ROOTS term=\$TERM_N kill=\$KILL_N fail=\$FAIL_N\""))
    }

    // ------------------------------------------------------------ parseTerminateReport

    @Test fun parseTerminateReport_doneAndExitedAreClean() {
        val done = StreamLifecycle.parseTerminateReport("noise\nEKTERM id=$id result=done wok=1 cok=1 roots=2 term=3 kill=1 fail=0\n")
        assertEquals("done", done.result)
        assertTrue(done.wrapperVerified)
        assertTrue(done.childVerified)
        assertEquals(2, done.roots)
        assertEquals(3, done.termSignaled)
        assertEquals(1, done.killSignaled)
        assertEquals(0, done.failed)
        assertTrue(done.clean)
        for (r in listOf("exited", "no-pidfile", "stale", "stale-boot")) {
            val rep = StreamLifecycle.parseTerminateReport("EKTERM id=$id result=$r")
            assertEquals(r, rep.result)
            assertTrue(r, rep.clean)
        }
    }

    @Test fun parseTerminateReport_failuresAndUnknownAreNotClean() {
        val fail = StreamLifecycle.parseTerminateReport("EKTERM id=$id result=done wok=1 cok=1 roots=1 term=1 kill=0 fail=2")
        assertEquals(2, fail.failed)
        assertFalse(fail.clean)
        val mismatch = StreamLifecycle.parseTerminateReport("EKTERM id=$id result=pidfile-mismatch")
        assertFalse(mismatch.clean)
        val unknown = StreamLifecycle.parseTerminateReport("EKTERM id=$id result=weird")
        assertFalse(unknown.clean)
        assertFalse(StreamLifecycle.parseTerminateReport("EKTERM id=$id result=done").clean)
    }

    @Test fun parseTerminateReport_missingOrGarbageFailsClosed() {
        for (txt in listOf("", "   ", "hello", "EKTERMX id=$id result=done", "EKTERM id=$id")) {
            val rep = StreamLifecycle.parseTerminateReport(txt)
            assertEquals(txt, "no-report", rep.result)
            assertEquals(1, rep.failed)
            assertFalse(rep.clean)
            assertFalse(rep.wrapperVerified)
        }
    }

    @Test fun parseTerminateReport_usesLastReportLine() {
        val txt = "EKTERM id=$id result=done wok=1 cok=1 roots=2 term=2 kill=0 fail=0\n" +
            "EKTERM id=$id result=pidfile-mismatch"
        val rep = StreamLifecycle.parseTerminateReport(txt)
        assertEquals("pidfile-mismatch", rep.result)
        assertFalse(rep.clean)
    }

    // ------------------------------------------------------------ 真 shell 冒烟（无 POSIX sh/Android /proc 的主机自动跳过）

    @Test fun trackedCommand_realShellFallbackKeepsStdoutStderrAndExitCode() {
        // 仅 Linux/Android 主机执行：需要真实 /proc/<pid>/stat 与可用的私有目录语义。
        assumeTrue("not a Linux host", System.getProperty("os.name").orEmpty().contains("Linux", ignoreCase = true))
        val shPath = listOf("/bin/sh", "/usr/bin/sh").map(::File).firstOrNull { it.canExecute() }?.absolutePath
        assumeTrue("no POSIX sh on this host", shPath != null)
        val marker = (System.getProperty("java.io.tmpdir") ?: "/tmp") + "/ek_probe_" + id
        val cmd = "printf 'out-ok\\n'; printf 'err-ok\\n' 1>&2; : > '" + marker + "'; exit 7"
        val script = StreamLifecycle.trackedCommand(id, cmd)
        val pb = ProcessBuilder(shPath ?: return, "-c", script).redirectErrorStream(true)
        val proc = pb.start()
        val out = proc.inputStream.bufferedReader().readText()
        val rc = proc.waitFor()
        // 主机上没有 /data/local/tmp/extractkit_stream 可写 → 走 exec sh -c 兜底，纯透传
        assertEquals("out-ok\nerr-ok\n", out)
        assertEquals(7, rc)
        assertTrue(File(marker).exists())
        File(marker).delete()
    }

    // ------------------------------------------------------------ 9.644: 流结束清理决策（ExtractEngine.stream / Ek98937 共用）

    @Test fun streamEndAction_eofOnlyClosesLocally() {
        assertEquals(StreamEndAction.CLOSE, streamEndAction(eof = true, parked = false))
        assertEquals(StreamEndAction.CLOSE, streamEndAction(eof = true, parked = true))
    }

    @Test fun streamEndAction_timeoutCancelFaultTerminatesRemote() {
        assertEquals(StreamEndAction.TERMINATE, streamEndAction(eof = false, parked = false))
    }

    @Test fun streamEndAction_parkedNeverKillsOrCloses() {
        // 安全豁免：僵尸对象被持有，原日志明确 "do not kill"，只能重启清理。
        assertEquals(StreamEndAction.LEAVE, streamEndAction(eof = false, parked = true))
    }

    // ------------------------------------------------------------ 9.646: 98260 成功驻留，不再等 420s 也不得 terminate

    @Test fun detachOnlyForPersistentPayloadThatActuallyHitSuccessMarker() {
        assertTrue(detachPersistentSuccess(persistOnSuccess = true, marker = "child report uid=0"))
        assertFalse(detachPersistentSuccess(persistOnSuccess = false, marker = "child report uid=0"))
        assertFalse(detachPersistentSuccess(persistOnSuccess = true, marker = null))
        assertTrue(PERSIST_SUCCESS_TAIL_MS in 1L..2000L)
    }

    @Test fun streamEndAction_successfulResidentPayloadLeavesPipeAndProcessAlive() {
        // 98260 fake_stage 成功后故意 pause 持有 cred 页：不能关读端（会 destroy）也不能 kill。
        assertEquals(
            StreamEndAction.LEAVE,
            streamEndAction(eof = false, parked = false, keepAlive = true),
        )
        // 万一它自己先退出/输出 EOF，仍只关本地读端。
        assertEquals(
            StreamEndAction.CLOSE,
            streamEndAction(eof = true, parked = false, keepAlive = true),
        )
        // 同一条失败路径不得借 keepAlive 逃逸：未命中成功标记仍回收。
        assertEquals(
            StreamEndAction.TERMINATE,
            streamEndAction(eof = false, parked = false, keepAlive = false),
        )
    }

    @Test fun streamOutcomeOk_requiresCleanFinishAndNoFailureEvidence() {
        assertTrue(streamOutcomeOk(marker = "[+] ksu ready", clean = true, failed = null, fatal = false))
        // 成功行之后又出现 PARKED / forged cred 等失败证据：即使正常 EOF 也不能算成功。
        assertFalse(streamOutcomeOk(marker = "[+] ksu ready", clean = true, failed = "PARKED", fatal = false))
        assertFalse(streamOutcomeOk(marker = "[+] ksu ready", clean = false, failed = null, fatal = false))
        assertFalse(streamOutcomeOk(marker = "[+] ksu ready", clean = true, failed = null, fatal = true))
        assertFalse(streamOutcomeOk(marker = null, clean = true, failed = null, fatal = false))
        // parked 也是失败证据：即使 marker 命中且 EOF 干净，也不能算成功。
        assertFalse(streamOutcomeOk(marker = "[+] ksu ready", clean = true, failed = null, fatal = false, parked = true))
    }
}
