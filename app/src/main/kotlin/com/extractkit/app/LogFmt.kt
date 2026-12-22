package com.extractkit.app

/**
 * 日志排版的唯一出口（纯函数）。规范：docs/LOGS.md；落盘全量，屏幕只显示结论/标记。
 *
 * 只用 2 列 gutter，语义固定、不许再发明新的：
 *   `$ ` 命令行、`> ` 结果行、`| ` 输出正文。
 * 方括号标记（[check] / [+] / [!] …）是 payload 自己打的，原样留在 gutter 之后，
 * StageMap 靠 substring 命中它们，所以这一层绝不能再加前缀去遮住它们。
 *
 * 为什么需要它：App 主动 exec 的每条命令都必须留下「命令 → 输出 → 结果」三行，
 * 否则真机上一句 rc=255 无法归因到某条命令（m01774 / m01876）。
 */
internal object LogFmt {

    /** 命令行超过这个字符数就只留头尾（base64 分块动辄几十 KB）。 */
    const val CMD_MAX_CHARS = 300
    const val CMD_HEAD = 160
    const val CMD_TAIL = 80

    /** 正文一行最多留这么多字符；payload 单行最长 1023 B，这里兜住异常长行。 */
    const val OUT_MAX_CHARS = 300

    /** 命令行：超长保留头尾，并显式标出被砍掉多少字符（不许静默腰斩）。 */
    fun commandLine(command: String): String =
        if (command.length <= CMD_MAX_CHARS) command
        else command.take(CMD_HEAD) + " …[" + command.length + " 字符]… " + command.takeLast(CMD_TAIL)

    /**
     * 9.678（真机 20261218-210619）：按**整行**从尾部凑够 maxChars。
     *
     * 以前三处直接 takeLast(1200)，是按字符切：把最老的一条证据行从中间切开，日志里于是
     * 出现 `und.ko size=387560 mode=ok` 这种半个行；去重是整串比对（RunModel.logDetail），
     * 半行和整行不相等，所以拦不住，屏幕上就是一条碎行。
     * 规则：从最后一行往前累加，直到超出预算；第一条越界的行整行保留（宁可多几十个字符，
     * 也不留半行）。空行按行参与计算，不额外裁剪。
     */
    fun tailLines(text: String, maxChars: Int = 1200): String {
        if (text.length <= maxChars) return text
        val lines = text.trimEnd('\n').lines()
        val out = ArrayDeque<String>()
        var used = 0
        for (i in lines.indices.reversed()) {
            val line = lines[i]
            if (out.isNotEmpty() && used + line.length + 1 > maxChars) break
            out.addFirst(line)
            used += line.length + 1
        }
        return out.joinToString("\n")
    }

    /** 正文：一行一条，超长截断并标出字符数。 */
    fun clip(line: String, maxChars: Int = OUT_MAX_CHARS): String =
        if (line.length <= maxChars) line
        else line.take(maxChars) + " …(+" + (line.length - maxChars) + " 字符)"

    /** 结果行：一条命令只有一行结果，句式固定，rc 永远在同一列。 */
    fun resultLine(verb: String, rc: Int, extra: String? = null): String {
        val tail = extra?.takeIf { it.isNotBlank() }?.let { " " + it } ?: ""
        return "> " + verb + " rc=" + rc + tail
    }

    /** 结果行的补充字段：无输出要显式说明，不能让「静默成功」看起来像没跑。 */
    fun outCount(lines: Int): String = if (lines == 0) "（无输出）" else "out=" + lines + " 行"

    /**
     * 屏幕日志的过滤口径（9.673，用户第 3 条）：只留关键、可诊断的行。
     *
     * 落盘日志不经过这里 —— RunModel.log() 先 store.append 再过滤，
     * 所以文件里仍是全量「命令 → 输出 → 结果」，屏幕上只剩结论、失败原因与 payload 标记。
     *
     * 丢掉的三类：命令行本身（`$ `）、成功的结果行（`> … rc=0`）、
     * 不带方括号标记的输出正文（`| `），以及引擎/链的逐步骤进度（`· `）。
     */
    fun visible(line: String, phase: RunPhase? = null): Boolean {
        val t = line.trim()
        if (t.isEmpty()) return false
        if (phase == RunPhase.CHECK) {
            // ③ 只留裁决、失败原因与结构行（-------、[③ …]）：清场扫描的命令与 rc 都不上屏，
            // 否则那段唯一的结论会被 "> exec rc=127" 这类噪声盖过去（m07384）。
            return t.startsWith("✓") || t.startsWith("!") || t.startsWith("-------") || t.startsWith("[")
        }
        if (t.startsWith("$ ")) return false
        if (t.startsWith("> ")) return !t.contains(" rc=0")
        if (t.startsWith("| ")) return t.contains("[")
        if (t.startsWith("·")) return phase == RunPhase.EXEC
        // 屏幕只保留结论与 payload 的方括号标记。原始 EK*_STAGE/PRECHECK/TICK/ENF0/SLIDE
        // 是落盘诊断字段，不是用户结论；它们上屏会伪装成失败/误报。RESULT 行保留。
        if (t.startsWith("EK") && t.contains("_RESULT=")) return true
        if (t.startsWith("EK") && t.matches(Regex("EK[0-9A-Za-z]+_[A-Z0-9_]+=.*"))) return false
        return true
    }
}
