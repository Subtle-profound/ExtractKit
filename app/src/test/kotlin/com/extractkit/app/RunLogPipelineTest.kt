package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.673（用户 m07138 第 2/3/4/5 条）的闸门：日志只上关键行、每段 ------- 隔开、
 * 模块最多查三次、推送直接覆盖且只报一行、成功后不再自动拉起管理器。
 * 纯函数部分直接跑；行为钉在源码结构上（与 RunModelTest 同一手法）。
 */
class RunLogPipelineTest {

    private fun main(name: String) =
        java.io.File("src/main/kotlin/com/extractkit/app/" + name).readText()

    @Test
    fun screenKeepsConclusionsAndDropsMechanics() {
        // 丢：命令行、成功结果行、无方括号标记的正文、引擎/链的逐步骤进度。
        assertFalse(LogFmt.visible("\$ uname -r"))
        assertFalse(LogFmt.visible("> exec rc=0 out=1 行"))
        assertFalse(LogFmt.visible("| payload 自己打的普通正文"))
        assertFalse(LogFmt.visible("· device.cfg src=builtin 6.1"))
        assertFalse(LogFmt.visible("   "))
        // 留：失败结果行、方括号标记、段分隔、结论与失败原因。
        assertTrue(LogFmt.visible("> exec rc=255 out=2 行"))
        assertTrue(LogFmt.visible("| [+] ksud module loaded"))
        assertTrue(LogFmt.visible("-------"))
        assertTrue(LogFmt.visible("[① 推送文件]"))
        assertTrue(LogFmt.visible("✓ 推送完毕：8 个文件"))
        assertTrue(LogFmt.visible("! 推送失败：ek-lz4 rc=1 short write"))
        assertTrue(LogFmt.visible("✓ 提权成功：/proc/modules 里有 ksud（本次提权成功）"))
    }

    @Test
    fun diskLogStaysCompleteWhileScreenIsFiltered() {
        val src = main("RunModel.kt")
        val log = src.substringAfter("fun log(line: String) {")
            .substringBefore("private var phase")
        val appendAt = log.indexOf("store.append(line)")
        val filterAt = log.indexOf("LogFmt.visible(line)")
        // 先落盘全量、再过滤上屏；顺序反了就等于把命令与 rc 一起丢掉。
        assertTrue(appendAt >= 0)
        assertTrue(filterAt > appendAt)
        assertTrue(log.contains("ringAppend(logs, line, 600)"))
    }

    @Test
    fun everyPhaseIsSeparatedByDashLine() {
        val src = main("RunModel.kt")
        assertEquals("-------", DASH_SEPARATOR)
        val mark = src.substringAfter("private fun markPhase(p: RunPhase) {")
            .substringBefore("private suspend fun moduleObservation")
        // 同一段重复上报不重打分隔；换段才打 ------- 加段名。
        assertTrue(mark.contains("if (cur == p) return"))
        assertTrue(mark.contains("log(DASH_SEPARATOR)"))
        assertTrue(mark.contains("log(\"[\" + p.label + \"]\")"))
        assertTrue(mark.indexOf("log(DASH_SEPARATOR)") < mark.indexOf("log(\"[\" + p.label"))
        // 起跑第一段也走 markPhase，否则第一段没有分隔行。
        val begin = src.substringAfter("private suspend fun beginRun(")
            .substringBefore("private fun runUid0")
        assertTrue(begin.contains("markPhase(RunPhase.PREPARE)"))
        assertFalse(begin.contains("phase = RunPhase.PREPARE"))
    }

    @Test
    fun moduleIsCheckedThreeTimesThenTheRunIsSettled() {
        // 1 秒窗口、500ms 间隔 ⇒ 最多三次探测；成功即以本次提权成功收尾。
        assertEquals(3L, MODULE_WAIT_MS / MODULE_POLL_MS + 1L)
        val src = main("RunModel.kt")
        assertTrue(src.contains("observeKsudModule(waitMs, MODULE_POLL_MS)"))
        assertTrue(src.contains("waitMs: Long = MODULE_WAIT_MS,"))
        // 用户第 5 条：成功后不再自动拉起管理器 —— 整条 openManager 通路都不许回来。
        assertFalse(src.contains("openManager"))
        val ui = main("GlassMainActivity.kt")
        assertFalse(ui.contains("model.openManager"))
        // 用户第 1 条：开始钮固定长胶囊、日志钮固定圆钮，授权不再决定形状。
        assertFalse(ui.contains("shizukuReady"))
        assertFalse(ui.contains("onShizukuMissing"))
    }

    @Test
    fun pushOverwritesEveryFileAndReportsOneLine() {
        val src = main("ExtractEngine.kt")
        // 不再「先探 sha256，命中就跳过」，也不再推后复核/chmod 补救。
        assertFalse(src.contains("up to date (sha256 + exec ok)"))
        assertFalse(src.contains("fun ensureExecutable("))
        assertTrue(src.contains("Shell.pushFile(path, bytes)"))
        assertTrue(src.contains("log(\"! 推送失败：\" + failed)"))
        assertTrue(src.contains("log(\"✓ 推送完毕：\" + pushed + \" 个文件\")"))
        // 三条自推路径（53361 / 99235 / 模块脚本）同样只走 pushFile。
        assertTrue(main("Ek53361.kt").contains("Shell.pushFile(path, bytes, exec)"))
        assertTrue(main("Ek99235.kt").contains("Shell.pushFile(path, bytes, exec)"))
        assertTrue(main("ManagerAudit.kt").contains("Shell.pushFile(SCRIPT, bytes, executable = true)"))
        assertFalse(main("Ek53361.kt").contains("pushVerified"))
        assertFalse(main("Ek99235.kt").contains("pushVerified"))
        assertFalse(main("ManagerAudit.kt").contains("pushVerified"))
    }
}
