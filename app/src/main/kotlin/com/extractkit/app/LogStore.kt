package com.extractkit.app

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 落盘日志。设备 panic/重启后 adb 会一起断，只有写进文件的日志能回看死在哪一步
 * —— 这是两个上游仓库都强调过的第一条纪律。
 */
class LogStore private constructor(private val ctx: Context) {

    companion object {
        @Volatile private var shared: LogStore? = null

        /**
         * 9.693（用户 m13964）：一次进程 = 一次会话 = 一份日志文件。
         * 以前日志面板自己 `remember { LogStore(ctx) }` 另起一个实例，stamp 是「打开面板那一刻」，
         * 指向一个还没创建的文件 —— 边跑边导日志就把空字符串写进分享文件，得到 0 B；
         * 只有大退重开、面板走历史文件那条路时才有内容。现在全进程共用同一份。
         */
        fun get(ctx: Context): LogStore =
            shared ?: synchronized(this) {
                shared ?: LogStore(ctx.applicationContext).also { shared = it }
            }
    }

    private val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(Date())

    private val dir: File by lazy {
        val base = ctx.getExternalFilesDir(null) ?: ctx.filesDir
        File(base, "logs").apply { mkdirs() }
    }

    val file: File by lazy {
        val f = File(dir, "extract-$stamp.log")
        prune(keep = 10, mine = f.name)
        f
    }

    /** Keep the newest `keep` logs (never the one this session writes). */
    private fun prune(keep: Int = 10, mine: String? = null) {
        runCatching {
            val all = dir.listFiles { f -> f.isFile && f.name.startsWith("extract-") && f.name.endsWith(".log") }
                ?.sortedByDescending { it.lastModified() }
                ?: return
            if (all.size <= keep) return
            all.filter { it.name != mine }.drop(keep - 1).forEach { runCatching { it.delete() } }
        }
    }

    @Synchronized
    fun append(line: String) {
        runCatching {
            file.appendText("$line\n")
        }
    }

    fun read(): String = runCatching { file.readText() }.getOrDefault("")

    /** 本次会话日志的文件名（导日志时用它命名，别再编一个）。 */
    fun name(): String = file.name

    /**
     * 9.674（m07384）：整份读某个历史文件。导日志要的是「落盘全量」—— 未被屏幕过滤器裁掉的
     * 每一行；9.679（m08438）起落盘行不再带 [HH:mm:ss.SSS] 前缀（文件名仍带时间戳）。
     * 以前导出走的是内存环（已过滤），所以只有 30 行。
     */
    fun readAll(f: File): String = runCatching { f.readText() }.getOrDefault("")

    /** 所有历史日志，最新的在前（本次会话的那份永远排第一）。 */
    fun history(): List<File> {
        val all = dir.listFiles { f -> f.isFile && f.name.startsWith("extract-") && f.name.endsWith(".log") }
            ?.sortedByDescending { it.lastModified() }
            ?.toMutableList()
            ?: mutableListOf()
        // 本次会话的日志只有在真的写过东西之后才存在；没写过就别塞一个空文件占住第 1 条，
        // 否则"上一次提权的日志"会被这个空壳顶掉，日志面板看起来是空的。
        if (all.none { it.absolutePath == file.absolutePath } && (file.exists() || all.isEmpty())) {
            all.add(0, file)
        }
        return all
    }

    /**
     * 只读文件末尾 maxBytes：日志可能是几百 KB，整份读进来会把主线程拖死。
     * 从第一个换行之后开始返回，保证不会切出半行。
     */
    fun tailFrom(f: File, maxBytes: Int = 262_144): String = runCatching {
        if (maxBytes <= 0) return@runCatching ""
        val len = f.length()
        // 轮转/截断造成的读不满：重试两次，仍失败才返回空串。
        var attempt = 0
        while (attempt < 3) {
            attempt++
            val from = if (len <= maxBytes) 0L else len - maxBytes
            val ok = runCatching {
                java.io.RandomAccessFile(f, "r").use { raf ->
                    val actualLen = raf.length()
                    if (actualLen < from) error("file truncated during read")
                    val want = minOf(len, actualLen) - from
                    if (want > maxBytes) error("file grew during read")
                    val buf = ByteArray(want.toInt())
                    raf.readFully(buf)
                    val text = String(buf, Charsets.UTF_8)
                    if (from == 0L) text else text.substringAfter('\n', text)
                }
            }
            if (ok.isSuccess) return@runCatching ok.getOrThrow()
            Thread.sleep(20)
        }
        ""
    }.getOrDefault("")


}
