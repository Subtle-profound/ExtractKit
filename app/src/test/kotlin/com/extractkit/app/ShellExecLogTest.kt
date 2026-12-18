package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * m01774 / m01876：每条执行结果都要进日志，且一条命令固定三段 ——
 * `$ 命令` / `| 输出` / `> 结果`。排版函数必须可预期（超长截断、输出取样、无输出显式说明）。
 */
class ShellExecLogTest {

    @Test
    fun shortCommandKeepsCommandLineThenResultAndMarksEmptyOutput() {
        val lines = shellExecLogLines("id -u", 0, "")
        assertEquals(2, lines.size)
        assertEquals("\$ id -u", lines[0])
        assertTrue(lines[1].startsWith("> exec rc=0"))
        assertTrue(lines[1].contains("无输出"))
    }

    @Test
    fun longCommandIsAbbreviatedButKeepsBothEnds() {
        val cmd = "echo " + "A".repeat(4000) + " TAILMARK"
        val lines = shellExecLogLines(cmd, 0, "ok")
        val head = lines[0]
        assertTrue(head.startsWith("\$ echo A"))
        assertTrue(head.contains("TAILMARK"))
        assertTrue(head.contains("字符]"))
        assertTrue(head.length < 500)
        // 结果行永远在最后，且不受命令行长度影响
        assertEquals("> exec rc=0 out=1 行", lines.last())
    }

    @Test
    fun multilineOutputSamplesFirstTwoAndLastLine() {
        val out = (1..9).joinToString("\n") { "line" + it }
        val lines = shellExecLogLines("cat /proc/modules", 1, out)
        assertEquals(6, lines.size)
        assertTrue(lines[1].startsWith("| ") && lines[1].contains("line1"))
        assertTrue(lines[2].contains("line2"))
        assertTrue(lines[3].contains("9 行"))
        assertTrue(lines[4].contains("line9"))
        assertEquals("> exec rc=1 out=9 行", lines[5])
    }

    @Test
    fun threeLinesAreKeptVerbatimWithoutSampler() {
        val lines = shellExecLogLines("ls", 0, "a\nb\nc")
        assertEquals(5, lines.size)
        assertEquals(listOf("| a", "| b", "| c"), lines.subList(1, 4))
        assertTrue(lines.none { it.contains("行，只列首尾") })
    }

    @Test
    fun overlongOutputLineIsClippedWithVisibleMarker() {
        val lines = shellExecLogLines("cat big", 0, "X".repeat(1000))
        val body = lines[1]
        assertTrue(body.contains("字符)"))
        assertTrue(body.length < 400)
    }
}
