package com.extractkit.app

import java.security.SecureRandom
import java.util.Random

/**
 * 9.644: tracked 流式执行的纯 JVM 契约 —— 只负责构造/解析 shell 文本，不碰 Android API，
 * 方便单测钉住「原命令语义不变」和「终止前先验明身份」两条底线。
 *
 * 远端布局（uid 2000 的 shell 域，不需要 root）：
 *   /data/local/tmp/extractkit_stream/<id>.pid   （umask 077，目录 700，原子 mv 落盘）
 * pid 文件首行：EKSTREAM1 id=<id> wrapper=<pid> child=<pid> pgid=<pgid> boot=<boot_id>
 *                wstart=<wrapper starttime ticks> cstart=<child starttime ticks>
 *
 * trackedCommand 把原命令原样包进 `sh -c '<cmd>'`，stdout/stderr 直接继承同一个管道，
 * wrapper 自己不往 stdout/stderr 打任何字，退出码由 wait 原样返回 —— 对外语义与原命令一致。
 * terminateCommand 只对「pid + /proc/<pid>/stat starttime + boot_id + cmdline 里的唯一 id」
 * 全部对得上的进程发信号，先 TERM（按进程组/整棵子进程树），宽限后 KILL 仍存活的；
 * 对不上或已退出的只清理 pid 文件，绝不按 pid 盲杀。
 */
internal object StreamLifecycle {

    const val DIR = "/data/local/tmp/extractkit_stream"
    const val PID_MARKER = "EKSTREAM1"
    const val REPORT_PREFIX = "EKTERM"
    const val TERM_GRACE_SECONDS = 2
    private const val ID_BYTES = 8
    private const val HEX = "0123456789abcdef"
    private val ID_RE = Regex("[0-9a-f]{16}")

    data class PidFile(
        val id: String,
        val wrapperPid: Int,
        val childPid: Int,
        val childPgid: Int,
        val bootId: String,
        val wrapperStart: Long,
        val childStart: Long,
    )

    data class TerminateReport(
        val result: String,
        val wrapperVerified: Boolean,
        val childVerified: Boolean,
        val roots: Int,
        val termSignaled: Int,
        val killSignaled: Int,
        val failed: Int,
    ) {
        /** 无残留失败信号的正常结局：done 且 fail=0，或本来就没有可终止的东西。 */
        val clean: Boolean
            get() = failed == 0 && result in CLEAN_RESULTS
    }

    private val CLEAN_RESULTS = setOf("done", "exited", "no-pidfile", "stale", "stale-boot")

    /** 单引号安全引用：把任意字符串变成 shell 的一个字面量参数。 */
    fun quote(s: String): String = "'" + s.replace("'", "'\\''") + "'"

    fun newId(): String = newId(SecureRandom())

    fun newId(random: Random): String {
        val bytes = ByteArray(ID_BYTES)
        random.nextBytes(bytes)
        val sb = StringBuilder(ID_BYTES * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xff
            sb.append(HEX[v ushr 4]).append(HEX[v and 0x0f])
        }
        return sb.toString()
    }

    fun isValidId(id: String): Boolean = ID_RE.matches(id)

    fun pidFilePath(id: String): String = DIR + "/" + id + ".pid"

    fun formatPidFile(
        id: String,
        wrapperPid: Int,
        childPid: Int,
        childPgid: Int,
        bootId: String,
        wrapperStart: Long,
        childStart: Long,
    ): String = PID_MARKER + " id=" + id + " wrapper=" + wrapperPid + " child=" + childPid +
        " pgid=" + childPgid + " boot=" + bootId + " wstart=" + wrapperStart + " cstart=" + childStart

    fun parsePidFile(text: String): PidFile? {
        val line = text.lineSequence().firstOrNull { it.isNotBlank() }?.trim() ?: return null
        val tokens = line.split(' ')
        if (tokens.firstOrNull() != PID_MARKER) return null
        val kv = HashMap<String, String>()
        for (t in tokens.drop(1)) {
            val i = t.indexOf('=')
            if (i > 0) kv[t.substring(0, i)] = t.substring(i + 1)
        }
        val id = kv["id"]?.takeIf { it.isNotEmpty() } ?: return null
        val wrapper = kv["wrapper"]?.toIntOrNull()?.takeIf { it > 1 } ?: return null
        val child = kv["child"]?.toIntOrNull()?.takeIf { it > 1 } ?: 0
        val pgid = kv["pgid"]?.toIntOrNull()?.takeIf { it > 1 } ?: 0
        val boot = kv["boot"] ?: ""
        val wstart = kv["wstart"]?.toLongOrNull()?.takeIf { it > 0 } ?: return null
        val cstart = kv["cstart"]?.toLongOrNull()?.takeIf { it > 0 } ?: -1L
        return PidFile(id, wrapper, child, pgid, boot, wstart, cstart)
    }

    /**
     * tracked wrapper：原命令放到后台子进程（优先 setsid 独立进程组），记录 pid 文件，
     * wait 后原样返回退出码并清理 pid 文件。全程不向 stdout/stderr 写任何字节。
     */
    fun trackedCommand(id: String, command: String): String {
        val qid = quote(id)
        val qcmd = quote(command)
        return listOf(
            "umask 077",
            "EK_ID=" + qid,
            "EK_DIR=" + quote(DIR),
            "EK_PID=\"\$EK_DIR/\$EK_ID.pid\"",
            "if mkdir -p \"\$EK_DIR\" 2>/dev/null; then chmod 700 \"\$EK_DIR\" 2>/dev/null; : > \"\$EK_PID\" 2>/dev/null; fi",
            "if [ ! -f \"\$EK_PID\" ] || [ ! -w \"\$EK_PID\" ]; then exec sh -c " + qcmd + "; fi",
            // setsid 若需要 fork，$! 指向立刻退出的包装进程；让内层 sh 先把自己的 $$ 写进 sidecar 文件再 exec 原命令。
            "rm -f \"\$EK_PID.inner\" 2>/dev/null",
            "if command -v setsid >/dev/null 2>&1; then setsid sh -c 'echo \$\$ > \"\$1\"; exec sh -c \"\$2\"' sh \"\$EK_PID.inner\" " + qcmd + " & else sh -c " + qcmd + " & fi",
            "EK_CHILD=\$!",
            "if [ -f \"\$EK_PID.inner\" ]; then i=0; while [ ! -s \"\$EK_PID.inner\" ] && [ \$i -lt 20 ]; do sleep 0.05 2>/dev/null || break; i=\$((i + 1)); done; if [ -s \"\$EK_PID.inner\" ]; then EK_CHILD=\$(head -n 1 \"\$EK_PID.inner\"); fi; fi",
            "EK_BOOT=\$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)",
            "EK_WSTART=\$(sed 's/.*) //' \"/proc/\$\$/stat\" 2>/dev/null | cut -d' ' -f20)",
            "EK_CINFO=\$(sed 's/.*) //' \"/proc/\$EK_CHILD/stat\" 2>/dev/null)",
            "EK_CSTART=\$(printf '%s\\n' \"\$EK_CINFO\" | cut -d' ' -f20)",
            "EK_PGID=\$(printf '%s\\n' \"\$EK_CINFO\" | cut -d' ' -f3)",
            "EK_TMP=\"\$EK_PID.tmp.\$\$\"",
            "if printf '%s\\n' \"EKSTREAM1 id=\$EK_ID wrapper=\$\$ child=\$EK_CHILD pgid=\$EK_PGID boot=\$EK_BOOT wstart=\$EK_WSTART cstart=\$EK_CSTART\" > \"\$EK_TMP\" 2>/dev/null; then mv -f \"\$EK_TMP\" \"\$EK_PID\" 2>/dev/null || rm -f \"\$EK_TMP\" 2>/dev/null; fi",
            "wait \"\$EK_CHILD\"",
            "EK_RC=\$?",
            "rm -f \"\$EK_PID\" \"\$EK_TMP\" \"\$EK_PID.inner\" 2>/dev/null",
            "exit \$EK_RC",
        ).joinToString("\n")
    }

    /**
     * 远端终止脚本：等 pid 文件（最多 1s）→ 校验 boot_id/starttime/cmdline 唯一 id →
     * 收集验证过的根及其全部子孙快照（pid:starttime）→ 进程组（仅当 pgid==child 且已验证）
     * 与逐 pid 先 TERM，宽限 graceSeconds 秒后对 starttime 未变的存活者 KILL。
     * 输出以 EKTERM 开头的单行报告，供 parseTerminateReport 解析与日志记录。
     */
    fun terminateCommand(id: String, graceSeconds: Int = TERM_GRACE_SECONDS): String {
        val qid = quote(id)
        val grace = if (graceSeconds < 0) 0 else graceSeconds
        return listOf(
            "EK_ID=" + qid,
            "EK_DIR=" + quote(DIR),
            "EK_PID=\"\$EK_DIR/\$EK_ID.pid\"",
            "EK_GRACE=" + grace,
            "ek_start() { sed 's/.*) //' \"/proc/\$1/stat\" 2>/dev/null | cut -d' ' -f20; }",
            "ek_field() { sed 's/.*) //' \"/proc/\$1/stat\" 2>/dev/null | cut -d' ' -f\"\$2\"; }",
            "ek_emit() { echo \"EKTERM id=\$EK_ID \$*\"; }",
            "ek_cleanup() { rm -f \"\$EK_PID\" \"\$EK_PID\".tmp.* 2>/dev/null; }",
            "ek_rmtmp() { rm -f \"\$EK_PID\".tmp.* 2>/dev/null; }",
            "i=0",
            "while [ ! -s \"\$EK_PID\" ] && [ \"\$i\" -lt 10 ]; do sleep 0.1 2>/dev/null || sleep 1; i=\$((i + 1)); done",
            "if [ ! -s \"\$EK_PID\" ]; then ek_emit \"result=no-pidfile\"; exit 0; fi",
            "LINE=\$(head -n 1 \"\$EK_PID\" 2>/dev/null)",
            "case \"\$LINE\" in \"EKSTREAM1 id=\$EK_ID \"*) : ;; *) ek_emit \"result=pidfile-mismatch\"; exit 0 ;; esac",
            "W=; C=; G=; B=; WS=; CS=",
            "for kv in \$LINE; do case \"\$kv\" in wrapper=*) W=\${kv#wrapper=} ;; child=*) C=\${kv#child=} ;; pgid=*) G=\${kv#pgid=} ;; boot=*) B=\${kv#boot=} ;; wstart=*) WS=\${kv#wstart=} ;; cstart=*) CS=\${kv#cstart=} ;; esac; done",
            "NOWB=\$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)",
            "if [ -n \"\$B\" ] && [ -n \"\$NOWB\" ] && [ \"\$B\" != \"\$NOWB\" ]; then ek_cleanup; ek_emit \"result=stale-boot\"; exit 0; fi",
            "W_OK=0",
            "if [ -n \"\$W\" ] && [ -n \"\$WS\" ] && [ \"\$(ek_start \"\$W\")\" = \"\$WS\" ]; then",
            "  CMD=\$(tr '\\000' ' ' < \"/proc/\$W/cmdline\" 2>/dev/null)",
            "  case \"\$CMD\" in *\"\$EK_ID\"*) W_OK=1 ;; esac",
            "fi",
            "C_OK=0",
            "if [ -n \"\$C\" ] && [ -n \"\$CS\" ] && [ \"\$(ek_start \"\$C\")\" = \"\$CS\" ]; then C_OK=1; fi",
            "if [ \"\$W_OK\" = 0 ] && [ \"\$C_OK\" = 0 ]; then",
            "  ALIVE=0",
            "  if [ -n \"\$W\" ] && [ -d \"/proc/\$W\" ]; then ALIVE=1; fi",
            "  if [ -n \"\$C\" ] && [ -d \"/proc/\$C\" ]; then ALIVE=1; fi",
            "  ek_cleanup",
            "  if [ \"\$ALIVE\" = 1 ]; then ek_emit \"result=stale\"; else ek_emit \"result=exited\"; fi",
            "  exit 0",
            "fi",
            "SNAP=\"\"",
            "STACK=\"\"",
            "if [ \"\$W_OK\" = 1 ]; then STACK=\"\$W\"; fi",
            "if [ \"\$C_OK\" = 1 ]; then STACK=\"\$STACK \$C\"; fi",
            "while [ -n \"\$STACK\" ]; do",
            "  set -- \$STACK",
            "  cur=\$1",
            "  shift",
            "  STACK=\"\$*\"",
            "  st=\$(ek_start \"\$cur\")",
            "  [ -n \"\$st\" ] || continue",
            "  case \" \$SNAP \" in *\" \$cur:\$st \"*) continue ;; esac",
            "  SNAP=\"\$SNAP \$cur:\$st\"",
            "  for f in /proc/[0-9]*/stat; do",
            "    [ -r \"\$f\" ] || continue",
            "    l=\$(cat \"\$f\" 2>/dev/null) || continue",
            "    p=\${l%% *}",
            "    r=\${l##*) }",
            "    set -- \$r",
            "    if [ \"\$2\" = \"\$cur\" ]; then STACK=\"\$STACK \$p\"; fi",
            "  done",
            "done",
            "MYPID=\$\$",
            "MYPGRP=\$(ek_field \"\$MYPID\" 3)",
            "TERM_N=0",
            "KILL_N=0",
            "FAILED=\"\"",
            "ek_fail() { case \" \$FAILED \" in *\" \$1 \"*) ;; *) FAILED=\"\$FAILED \$1\" ;; esac; }",
            "GRP=\"\"",
            "if [ \"\$C_OK\" = 1 ] && [ -n \"\$G\" ] && [ \"\$G\" = \"\$C\" ] && [ \"\$G\" -gt 1 ] 2>/dev/null && [ \"\$G\" != \"\$MYPGRP\" ]; then GRP=\"\$G\"; fi",
            "for tok in \$SNAP; do",
            "  pid=\${tok%%:*}",
            "  want=\${tok#*:}",
            "  [ \"\$(ek_start \"\$pid\")\" = \"\$want\" ] || continue",
            "  if [ \"\$pid\" -le 1 ] 2>/dev/null || [ \"\$pid\" = \"\$MYPID\" ]; then continue; fi",
            "  if kill -TERM \"\$pid\" 2>/dev/null; then TERM_N=\$((TERM_N + 1)); else if [ -d \"/proc/\$pid\" ]; then ek_fail \"\$pid\"; fi; fi",
            "done",
            "if [ -n \"\$GRP\" ]; then if kill -TERM -- \"-\$GRP\" 2>/dev/null || kill -TERM \"-\$GRP\" 2>/dev/null; then TERM_N=\$((TERM_N + 1)); else ek_fail \"g\$GRP\"; fi; fi",
            "if [ \"\$TERM_N\" -gt 0 ] && [ \"\$EK_GRACE\" -gt 0 ] 2>/dev/null; then sleep \"\$EK_GRACE\"; fi",
            "for tok in \$SNAP; do",
            "  pid=\${tok%%:*}",
            "  want=\${tok#*:}",
            "  cur=\$(ek_start \"\$pid\")",
            "  [ -n \"\$cur\" ] || continue",
            "  [ \"\$cur\" = \"\$want\" ] || continue",
            "  if [ \"\$pid\" -le 1 ] 2>/dev/null || [ \"\$pid\" = \"\$MYPID\" ]; then continue; fi",
            "  if kill -KILL \"\$pid\" 2>/dev/null; then KILL_N=\$((KILL_N + 1)); else if [ -d \"/proc/\$pid\" ]; then ek_fail \"\$pid\"; fi; fi",
            "done",
            "if [ -n \"\$GRP\" ]; then if kill -KILL -- \"-\$GRP\" 2>/dev/null || kill -KILL \"-\$GRP\" 2>/dev/null; then KILL_N=\$((KILL_N + 1)); else ek_fail \"g\$GRP\"; fi; fi",
            "ROOTS=\$((W_OK + C_OK))",
            "set -- \$FAILED",
            "FAIL_N=\$#",
            "ek_rmtmp",
            "if [ \"\$FAIL_N\" = 0 ]; then ek_cleanup; fi",
            "ek_emit \"result=done wok=\$W_OK cok=\$C_OK roots=\$ROOTS term=\$TERM_N kill=\$KILL_N fail=\$FAIL_N\"",
            "exit 0",
        ).joinToString("\n")
    }

    fun parseTerminateReport(output: String): TerminateReport {
        var map: Map<String, String>? = null
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (!line.startsWith(REPORT_PREFIX + " ")) continue
            val kv = HashMap<String, String>()
            for (tok in line.split(' ')) {
                val i = tok.indexOf('=')
                if (i > 0) kv[tok.substring(0, i)] = tok.substring(i + 1)
            }
            if (kv.containsKey("result")) map = kv
        }
        val m = map ?: return TerminateReport("no-report", false, false, 0, 0, 0, 1)
        val result = m["result"] ?: "unknown"
        val failRaw = m["fail"]
        // 9.644: fail 字段缺失/非数字时 fail-closed —— done 却报不出失败数为 0，不算 clean。
        val failed = if (failRaw == null) {
            if (result == "done") 1 else 0
        } else {
            failRaw.toIntOrNull() ?: 1
        }
        return TerminateReport(
            result = result,
            wrapperVerified = m["wok"] == "1",
            childVerified = m["cok"] == "1",
            roots = m["roots"]?.toIntOrNull() ?: 0,
            termSignaled = m["term"]?.toIntOrNull() ?: 0,
            killSignaled = m["kill"]?.toIntOrNull() ?: 0,
            failed = failed,
        )
    }
}

/**
 * 9.646：流式读取结束后的清理决策。
 * 正常 EOF 只关本地；取消/超时/异常终止远端；parked 或已拿到驻留型 payload 的成功标记时，
 * 远端进程是活页的持有者，宁可留下它的管道，也不能 kill 或关闭读端把它连带销毁。
 */
internal enum class StreamEndAction { CLOSE, TERMINATE, LEAVE }

/** 成功标记之后仅收很短一段尾部日志；随即把驻留进程从 UI 读取中脱离，不等待永不出现的 EOF。 */
internal const val PERSIST_SUCCESS_TAIL_MS = 800L

internal fun streamEndAction(eof: Boolean, parked: Boolean, keepAlive: Boolean = false): StreamEndAction = when {
    eof -> StreamEndAction.CLOSE
    parked || keepAlive -> StreamEndAction.LEAVE
    else -> StreamEndAction.TERMINATE
}

/** 驻留型 payload 只在真正命中成功标记后才脱离读取，失败/超时仍走原有回收路径。 */
internal fun detachPersistentSuccess(persistOnSuccess: Boolean, marker: String?): Boolean =
    persistOnSuccess && marker != null

/** 流式结果的唯一成功判据：命中成功标记、正常结束，且之后没有出现任何失败证据（含 parked/fatal）。 */
internal fun streamOutcomeOk(marker: String?, clean: Boolean, failed: String?, fatal: Boolean, parked: Boolean = false): Boolean =
    marker != null && clean && failed == null && !fatal && !parked
