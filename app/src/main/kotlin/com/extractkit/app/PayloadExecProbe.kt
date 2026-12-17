package com.extractkit.app

/**
 * 9.643: payload 不仅要字节正确，还要能执行。
 *
 * sha256 命中只证明内容没坏；缓存的文件可能没有执行位，或被 mount/SELinux 拒绝。
 * repairCommand 先尝试恢复 0755，再做 -x 检查并抓一行 ls -ldZ，部署层据此决定是否重推。
 */
internal object PayloadExecProbe {
    const val CHMOD_MARKER = "EK_CHMOD="
    const val EXEC_MARKER = "EK_EXEC="
    private val MODE_LINE = Regex("^[-dlcbps][-rwxStT]{9}\\s")

    data class Status(
        val executable: Boolean,
        val chmodRc: Int?,
        val stat: String,
    )

    private fun quote(path: String): String = "'" + path.replace("'", "'\\''") + "'"

    fun repairCommand(path: String): String {
        val p = quote(path)
        return "chmod 0755 $p 2>&1; echo ${CHMOD_MARKER}\$?; " +
            "test -x $p; echo ${EXEC_MARKER}\$?; " +
            "LC_ALL=C ls -ldZ $p 2>&1 | head -n 1"
    }

    fun parse(output: String): Status {
        var executable = false
        var chmodRc: Int? = null
        var stat = ""
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith(CHMOD_MARKER) -> chmodRc = line.removePrefix(CHMOD_MARKER).toIntOrNull()
                line.startsWith(EXEC_MARKER) -> executable = line.removePrefix(EXEC_MARKER).trim() == "0"
                // chmod 的报错也在输出里，只认 ls -ldZ 的模式行，不能把它当文件状态。
                stat.isEmpty() && MODE_LINE.containsMatchIn(line) -> stat = line
            }
        }
        return Status(executable, chmodRc, stat)
    }

    /** 126 = 文件不可执行；127 = 解释器/依赖找不到。两者都别再空跑主链。 */
    fun isLaunchFailure(exitCode: Int?): Boolean = exitCode == 126 || exitCode == 127

    fun failureHint(status: Status): String = when {
        status.stat.contains("No such file", ignoreCase = true) -> "payload missing at launch path"
        status.chmodRc != null && status.chmodRc != 0 ->
            "chmod rc=${status.chmodRc}; check file owner, immutable flag or filesystem mount"
        status.executable -> ""
        else -> "exec bit still absent or blocked by noexec/SELinux; check stat line"
    }
}
