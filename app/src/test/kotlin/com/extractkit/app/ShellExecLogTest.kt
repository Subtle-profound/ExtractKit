package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** m01774：每条执行结果都要进日志 —— 排版函数必须可预期（超长命令截断、输出取样、空输出显式说明）。 */
class ShellExecLogTest {

    @Test
    fun shortCommandKeepsWholeLineAndMarksEmptyOutput() {
        val lines = shellExecLogLines("id -u", 0, "")
        assertEquals(1, lines.size)
        assertTrue(lines[0].startsWith("\$ id -u"))
        assertTrue(lines[0].contains("rc=0"))
        assertTrue(lines[0].contains("无输出"))
    }

    @Test
    fun longCommandIsAbbreviatedButKeepsBothEnds() {
        val cmd = "echo " + "A".repeat(4000) + " TAILMARK"
        val head = shellExecLogLines(cmd, 0, "ok")[0]
        assertTrue(head.startsWith("\$ echo A"))
        assertTrue(head.contains("TAILMARK"))
        assertTrue(head.contains("字符]"))
        assertTrue(head.length < 500)
    }

    @Test
    fun multilineOutputSamplesFirstTwoAndLastLine() {
        val out = (1..9).joinToString("\n") { "line" + it }
        val lines = shellExecLogLines("cat /proc/modules", 1, out)
        assertEquals(5, lines.size)
        assertTrue(lines[0].contains("rc=1"))
        assertTrue(lines[1].contains("line1"))
        assertTrue(lines[2].contains("line2"))
        assertTrue(lines[3].contains("9 行"))
        assertTrue(lines[4].contains("line9"))
    }

    @Test
    fun threeLinesAreKeptVerbatimWithoutSampler() {
        val lines = shellExecLogLines("ls", 0, "a\nb\nc")
        assertEquals(4, lines.size)
        assertTrue(lines[3].contains("c"))
        assertTrue(lines.none { it.contains("行，只列首尾") })
    }
}
