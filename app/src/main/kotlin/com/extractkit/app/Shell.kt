package com.extractkit.app

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import rikka.shizuku.Shizuku
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * shell 上下文访问层。
 *
 * Shizuku 的 `newProcess()` 是 private 的，普通 App 只能通过 **UserService** 拿到
 * 以 shell(uid 2000) 身份运行的进程，所以这里的正路是：
 *
 *   Shizuku.bindUserService()  →  ExtractUserService(跑在 shell 上下文)
 *        →  exec / execStream / pushFile
 *
 * 没有 Shizuku 授权时所有方法都返回失败，不会退回本地进程 —— 本机 uid 打不动内核。
 */
object Shell {

    const val PERMISSION_REQUEST = 4101

    @Volatile
    private var service: IExtractService? = null

    @Volatile
    private var boundConnection: ServiceConnection? = null

    @Volatile
    private var boundArgs: Shizuku.UserServiceArgs? = null

    @Volatile
    private var lastError: String? = null

    /** 9.286: reap 自己的结论单独记一份。lastError 会被 bind 失败覆盖，窄窗口诊断会被吃掉。 */
    @Volatile
    private var reapNote: String? = null

    /** 记住最近一次 connect 的 Context，binder 失效时用来原地重连。 */
    @Volatile
    private var appContext: Context? = null

    /** connect 串行化：两条路径同时 bind 会起两个 :shell，互相把对方顶掉。 */
    private val gate = Any()

    /** 正在 bindUserService 的窗口期：这期间绝不能 reap（会 kill 掉自己刚 fork 的 :shell）。 */
    @Volatile
    private var binding = false

    /** 每次 connect/disconnect 递增；迟到的 onServiceConnected 发现代数不符就丢弃，避免写入孤儿连接。 */
    @Volatile
    private var bindGeneration = 0

    /** 每个进程生命周期只打扫一次遗留进程，避免每次重绑都去 su 一趟。 */
    @Volatile
    private var reaped = false

    fun alive(): Boolean = try {
        Shizuku.pingBinder()
    } catch (t: Throwable) {
        false
    }

    fun granted(): Boolean = try {
        alive() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (t: Throwable) {
        false
    }

    fun requestPermission() {
        runCatching { if (alive()) Shizuku.requestPermission(PERMISSION_REQUEST) }
    }

    fun providerUid(): Int = try {
        if (alive()) Shizuku.getUid() else -1
    } catch (t: Throwable) {
        -1
    }

    fun connected(): Boolean = service != null && isAlive()

    private fun isAlive(): Boolean = try {
        service?.asBinder()?.isBinderAlive == true
    } catch (t: Throwable) {
        false
    }

    fun error(): String? = lastError

    /**
     * 绑定 UserService。**必须在非主线程调用**：ServiceConnection 回调走主线程，
     * 在主线程上等 latch 会自己把自己锁死。
     *
     * 9.286：HONOR 上卡在「connect Shizuku UserService」的两个真实原因都堵住了：
     *  1) 重绑前那次 reapStaleUserServices() 按进程名 pgrep，会把 bindUserService
     *     刚 fork 出来的我们自己的 :shell 一起 kill -9 —— binder 永不回调、超时、
     *     再重绑再 kill，看着就是永久卡住。现在只杀「绑定开始之前」的快照 pid；
     *  2) 三枪之间一句日志都没有，界面像死机。现在每枪都报 binder/版本/超时。
     * 另外 connect 串行化，避免两条路径同时 bind 起两个 :shell 互相顶掉。
     */
    fun connect(ctx: Context, timeoutMs: Long = 0, onProgress: ((String) -> Unit)? = null): Boolean =
        synchronized(gate) {
            val started = System.currentTimeMillis()
            // 9.669: a bind that never calls back means "not authorized / cannot start in background".
            // Waiting 6+12+20s only delays the same answer, so the hot path gets two shorter shots.
            val budget = if (timeoutMs > 0) listOf(timeoutMs) else listOf(5_000L, 10_000L)
            if (!reaped) {
                reaped = true
                // 9.286: reap 必须严格跑在第一枪 bind 之前。否则它取 pid 快照时我们自己的
                // :shell 可能已经在起来了，就又绕回「自己杀自己」那条路。
                runCatching { reapStaleUserServices()?.join(1_200) }
            }
            budget.forEachIndexed { i, ms ->
                // attempt-level binder/uid dump is noise; the summary below reports all of it once
                if (connectOnce(ctx, ms)) {
                    onProgress?.invoke("· shizuku: UserService connected")
                    return@synchronized true
                }
                // per-attempt failure is included in the final summary; do not emit it twice
                if (i + 1 < budget.size) runCatching { Thread.sleep(400) }
            }
            // 9.286: one summary line, so the phone-side log answers "how long, which side, why".
            onProgress?.invoke(
                "! shizuku: all " + budget.size + " attempts failed in " +
                    ((System.currentTimeMillis() - started) / 1000) + "s" +
                    " (binder=" + (if (alive()) "ok" else "down") +
                    " version=v" + runCatching { Shizuku.getVersion() }.getOrDefault(-1) +
                    " providerUid=" + providerUid() +
                    "; last: " + (lastError ?: "unknown") +
                    "; reap: " + (reapNote ?: "none") + ")",
            )
            false
        }

    private fun connectOnce(ctx: Context, timeoutMs: Long): Boolean {
        if (service != null && isAlive()) return true
        // 还拿着旧连接但已经不通了：先解绑，避免又起一个新进程
        if (boundConnection != null) disconnect()
        if (!granted()) {
            // 分清「没运行」和「没授权」：这两种情况用户要做的事完全不同。
            val up = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
            lastError = if (up) "Shizuku unauthorized (grant ExtractKit access in Shizuku)"
                       else "Shizuku not running (start it via wireless debugging first)"
            return false
        }
        lastError = null

        val app = ctx.applicationContext
        appContext = app
        val args = Shizuku.UserServiceArgs(
            ComponentName(app.packageName, ExtractUserService::class.java.name),
        )
            .daemon(false)
            .processNameSuffix("shell")
            .debuggable(false)
            .version(BuildConfig.VERSION_CODE)

        val latch = CountDownLatch(1)
        val gen = ++bindGeneration
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
                // 超时后迟到的回调：这一代已经作废，绝不能再写 service。
                if (gen != bindGeneration) {
                    runCatching { Shizuku.unbindUserService(args, this, true) }
                    latch.countDown()
                    return
                }
                service = runCatching { IExtractService.Stub.asInterface(binder) }.getOrNull()
                if (service == null) lastError = "UserService binder cast failed"
                latch.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                if (gen == bindGeneration) service = null
                lastError = "UserService disconnected"
                latch.countDown()
            }
        }
        boundConnection = connection

        binding = true
        try {
            Handler(Looper.getMainLooper()).post {
                runCatching { Shizuku.bindUserService(args, connection) }
                    .onFailure {
                        lastError = "bind failed: " + it
                        latch.countDown()
                    }
            }

            val done = runCatching { latch.await(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            if (!done || service == null) {
                if (lastError == null)
                    lastError = "UserService did not start (" + (timeoutMs / 1000) + "s timeout): check Shizuku is running, this app is authorized, background start is allowed" +
                        " (Shizuku v" + runCatching { Shizuku.getVersion() }.getOrDefault(-1) + ", providerUid=" + providerUid() + ")"
                runCatching { Shizuku.unbindUserService(args, connection, true) }
                bindGeneration++
                service = null
                boundConnection = null
                boundArgs = null
                return false
            }
        } finally {
            binding = false
        }
        boundArgs = args
        return true
    }

    /**
     * 清掉上一次会话遗留的 UserService 进程。
     *
     * Shizuku 的 UserService 是**独立进程**（com.extractkit.app:shell）。App 被
     * 强停/被杀时 binder 直接断，Shizuku 不会回收那个进程，于是它变成 ppid=1 的
     * 孤儿，每个约 130 MB。
     *
     * 9.286：只杀「调用这一刻之前就存在」的 pid 快照，且真正 kill 之前再确认一次
     * 我们没在 bind 窗口里 —— 旧实现按名字 pgrep，会把刚 fork 出来的自己杀了。
     */
    /**
     * 统一跑一条 su 命令：带超时、强制回收与并发读取输出（避免管道写满阻塞）。
     * 超时或 su 起不来返回 null；否则返回 (exitCode, 合并输出)。
     */
    private fun runSu(cmd: String, timeoutMs: Long): Pair<Int, String>? {
        var proc: Process? = null
        try {
            val p = ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start()
            proc = p
            val buf = StringBuilder()
            val reader = Thread {
                runCatching {
                    p.inputStream.bufferedReader().use { r ->
                        val chunk = CharArray(4096)
                        while (true) {
                            val n = r.read(chunk)
                            if (n < 0) break
                            synchronized(buf) { if (buf.length < 64 * 1024) buf.append(chunk, 0, n) }
                        }
                    }
                }
            }
            reader.isDaemon = true
            reader.start()
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly()
                p.waitFor(500, TimeUnit.MILLISECONDS)
                return null
            }
            reader.join(500)
            return p.exitValue() to synchronized(buf) { buf.toString() }
        } catch (t: Throwable) {
            runCatching { proc?.destroyForcibly() }
            return null
        } finally {
            runCatching { proc?.inputStream?.close() }
        }
    }

    private fun reapStaleUserServices(): Thread? {
        val job = Thread {
            runCatching {
                val pids = staleShellPids()
                if (pids.isEmpty()) return@runCatching
                if (service != null || binding) {
                    reapNote = "reap skipped: our own UserService is up"
                    return@runCatching
                }
                val cmd = pids.joinToString(" ") { "kill -9 " + it + " 2>/dev/null;" }
                runSu(cmd, 4_000)
            }
        }
        job.isDaemon = true
        job.name = "extractkit-reap"
        job.start()
        return job
    }

    /** su 现在能不能用。用 `su -c true` 探：非零退出、超时、抛异常一律算不可用。 */
    private fun suAvailable(): Boolean = runSu("true", 2_000)?.first == 0

    /** 上一会话遗留的 :shell pid 列表；有 payload 进程活着时返回空表（不打扫）。 */
    private fun staleShellPids(): List<Int> {
        // 9.286: 设备上还没有 su 的时候，下面每条 ProcessBuilder("su", ...) 都直接抛异常，
        // 被 runCatching 吞掉后日志一句不剩 —— 看起来像「打扫过了」，其实什么都没做。
        // 先探一次 su，把这两种情况在日志里分开。
        if (!suAvailable()) {
            reapNote = "reap skipped: no su yet"
            return emptyList()
        }
        // 9.692（审计 L-22）: 原模式 'extract-kit/ek' 全仓没有生产者能命中 —— 四条链的载荷
        // cmdline 分别是 ek53361 / ek9923s / ek143204/uar / ./ek99491tracefs.bin（99491 还是
        // cwd 相对路径），守卫因此恒不命中，重连时会把持页的 :shell 一起 kill -9。
        // 同时把「探测命令自身」挡掉：pgrep 只排除自己，不排除包它的 sh -c，所以每个候选都
        // 用 [x] 断开字面量（sh -c 的 cmdline 里是 'ek9923[5]'，ERE 'ek9923[5]' 不匹配它）。
        val guardPattern = "'ek5336[1]|ek9923[5]|ek14320[4]|ek99491tracef[s]|ksu_stage.s[h]'";
        val guard = runSu("pgrep -f " + guardPattern + " | head -n 1", 2_000) ?: return emptyList()
        val alive = guard.second.trim()
        if (alive.isNotEmpty()) {
            reapNote = "reap skipped: payload pid=" + alive + " alive (isolate)"
            return emptyList()
        }
        val q = runSu("pgrep -f 'com.extractkit.app:shell'", 2_000) ?: return emptyList()
        return q.second
            .lineSequence().mapNotNull { it.trim().toIntOrNull() }.toList()
    }

    fun disconnect() {
        bindGeneration++
        val args = boundArgs
        val conn = boundConnection
        if (args != null && conn != null) {
            runCatching { Shizuku.unbindUserService(args, conn, false) }
        }
        service = null
        boundConnection = null
        boundArgs = null
    }

    // -------------------------------------------------------------- 一次性执行

    /** 9.293：最近一次 exec/pushFile 拿到的完整异常文本（不再 take(8) 截断，供 SHELL_* 分类）。 */
    @Volatile
    private var lastExecError: String? = null

    fun lastExecErrorText(): String? = lastExecError

    /** 9.293: the UserService reports its own cwd/sh/fd state when the shell channel is unusable. */
    fun diag(): String {
        val svc = service ?: return "not connected (" + (lastError ?: "no service") + ")"
        return try {
            svc.diag()
        } catch (t: Throwable) {
            "diag failed: " + t
        }
    }

    /** 9.295：上一次 pushFile 的分块/落盘实数，日志里打出来才知道写到哪一步断的。 */
    @Volatile
    var lastPushInfo: String? = null
        private set

    /** 9.7xx：命中「设备上已是当前版本」时由调用方补一条来源说明（lastPushInfo 对外只读）。 */
    internal fun recordPushInfo(info: String) {
        lastPushInfo = info
    }

    // ---------------------------------------------------------------- 执行留痕（m01774）

    /**
     * 在设备上执行的每一条命令都要留痕。
     *
     * 以前只有调用方愿意写的那部分才进日志 —— 全仓 80 个调用点里大半把 rc / 输出直接丢掉
     * （rm、mkdir、chmod、su -c id、sha256sum…），出问题时日志里只剩「链路失败」，
     * 看不到是哪条命令、退出码多少、输出了什么。这里由 Shell 自己在每次执行后回调，
     * 调用方漏写也不影响证据完整性。
     */
    @Volatile
    private var tracer: ((String) -> Unit)? = null

    fun setTracer(f: ((String) -> Unit)?) {
        tracer = f
    }

    private fun trace(line: String) {
        val f = tracer ?: return
        try {
            f(line)
        } catch (_: Throwable) {
            // 日志回调自身出问题不能影响执行路径。
        }
    }

    /**
     * 执行记录的排版（纯函数）：命令超长（base64 分块写入动辄几十 KB）只留头尾；
     * 输出多于 3 行只留前两行与末行，避免一条命令把整个日志面板刷掉。
     */

    fun exec(command: String): Pair<Int, String> {
        val result = execRaw(command)
        for (l in shellExecLogLines(command, result.first, result.second)) trace(l)
        return result
    }

    private fun execRaw(command: String): Pair<Int, String> {
        // binder 失效（管理器重启 / 进程被收）时先原地重连一次。
        // 以前直接返回 -1，"su -c id" 会被误判成「没有 root」。
        var svc = service
        if (svc == null || !isAlive()) {
            val ctx = appContext
            if (ctx != null) {
                runCatching { connect(ctx, 5_000) }
                svc = service
            }
        }
        if (svc == null) {
            val why = lastError ?: "UserService 未连接"
            lastExecError = why
            return -1 to why
        }
        return try {
            val raw = svc.exec(command)
            val idx = raw.indexOf('\n')
            if (idx < 0) {
                // 服务端异常分支返回的是没有换行的 "-1 换行 异常原文"，原文即原因。
                if (raw.startsWith("java.") || raw.startsWith("android.")) lastExecError = raw
                -1 to raw
            } else {
                val rc = raw.substring(0, idx).toIntOrNull()
                if (rc == null) {
                    lastExecError = raw
                    -1 to raw
                } else {
                    lastExecError = null
                    rc to raw.substring(idx + 1)
                }
            }
        } catch (t: Throwable) {
            lastExecError = t.toString()
            -1 to t.toString()
        }
    }

    // ---------------------------------------------------------------- root 通道（9.289）

    /**
     * payload 成功后留下的 su 通道。
     *
     * 9.288 的教训：我们的 ksu_stage.sh 一直在 uid=2000 下跑，连管理器包里的 ksud 都读不到
     * （/data/app 不可读），最后那句 "late-load skipped: kernelsu already loaded" 是假成功 ——
     * 模块是 payload 装的，管理器 appid 却是 payload 自己认的包名，所以 MapleSu/XEC 都显示未安装。
     * 候选按参考实现可能落地的位置排序，命中一个就缓存；命中判据只有 `id -u` == 0。
     */
    /** 否结果缓存时长：足够挡住一轮里的重复探测，又不至于把晚出现的 su 永久判死。 */
    private const val ROOT_NEG_TTL_MS = 20_000L

    // 9.678（真机 20261218-210619）：真机上 su 落在 /data/adb/ksu/bin/su（ksu 自己的 bin），
    //   所以它排第一；其余保留参考实现可能落地的位置。顺序只影响首次命中，判据仍是 id -u == 0。
    private val ROOT_CANDIDATES = listOf(
        "/data/adb/ksu/bin/su -c",
        "/data/local/tmp/su -c",
        "su -c",
        "/system/bin/su -c",
        "/data/local/tmp/ksud su -c",
    )

    /**
     * 9.678：先探一次「这些 su 到底在不在」。
     *
     * 以前四个候选无条件全试，没有 su 的机器上每条都留一行 `> exec rc=127`，而
     * LogFmt.visible 只丢 rc=0 的结果行 ⇒ 屏幕上必现一行 rc=127 的噪声。
     * 这条扫描命令 rc 恒 0（末尾 true），只输出 `EKSU=<path>` 标记行（无方括号，不上屏）。
     */
    private const val ROOT_EXISTS_PROBE =
        "for c in /data/adb/ksu/bin/su /system/bin/su /data/local/tmp/su /data/local/tmp/ksud; do " +
            "[ -x \"\$c\" ] && printf 'EKSU=%s\\n' \"\$c\"; done; " +
            "command -v su >/dev/null 2>&1 && echo EKSU=su; true"

    /** 候选对应的二进制路径（`su -c` 的裸名靠 PATH；ksud 的写法是 `<bin> su -c`）。 */
    private fun rootBinary(cand: String): String =
        if (cand.startsWith("/data/local/tmp/ksud ")) "/data/local/tmp/ksud" else cand.removeSuffix(" -c")

    /**
     * 扫描结果为空（exec 失败 / 输出不可解析）不是否定证据：宁可多试一遍，
     * 也不要把 root 通道永久判死（负缓存已经有 20 s TTL，多试一次的代价是一次 binder 往返）。
     */
    private fun existingRootCandidates(): List<String> {
        val r = exec(ROOT_EXISTS_PROBE)
        if (r.first != 0) return ROOT_CANDIDATES
        val have = r.second.lineSequence().map { it.trim() }
            .filter { it.startsWith("EKSU=") }
            .map { it.removePrefix("EKSU=") }
            .toSet()
        if (have.isEmpty()) return ROOT_CANDIDATES
        return ROOT_CANDIDATES.filter { rootBinary(it) in have }.ifEmpty { ROOT_CANDIDATES }
    }

    @Volatile private var rootPrefix: String? = null
    /** 上次探测（无论成败）的时刻；0 表示从未探测。 */
    @Volatile private var rootProbedAt = 0L

    /** 用 root 通道执行一条 shell 命令；没有通道返回 (255, "no root channel")。 */
    /**
     * 9.289: probe the su channel once and cache it. force=true re-probes (the payload may
     * have just installed one). The only accepted proof is `id -u` == 0.
     */
    fun probeRoot(force: Boolean = false): String? {
        if (!force) {
            val cached = rootPrefix
            if (cached != null) return cached
            // 9.7xx: 「没找到」不再永久缓存。以前 rootProbed 一旦置真就恒返回 null，
            // 于是「开跑前 su 还没授权 / payload 刚装好 su 还没出现」会让本次进程内
            // execRoot 永远拿 255，后续判据、清理、ksu_stage 全走不可用分支。
            // 现在负结果只保活 NEG_TTL_MS，过点重新探；命中路径仍然永久缓存。
            val at = rootProbedAt
            if (at != 0L && System.currentTimeMillis() - at < ROOT_NEG_TTL_MS) return null
        }
        rootProbedAt = System.currentTimeMillis()
        rootPrefix = null
        for (cand in existingRootCandidates()) {
            val r = exec(cand + " " + shQuote("id -u 2>&1"))
            if (r.first != 0) continue
            val v = r.second.lineSequence().map { it.trim() }.lastOrNull { it.isNotEmpty() } ?: continue
            if (v == "0") {
                rootPrefix = cand
                return cand
            }
        }
        return null
    }

    fun execRoot(command: String): Pair<Int, String> {
        val prefix = probeRoot()
        if (prefix == null) {
            trace("\$ (root) " + command.take(200) + "  → 没有 root 通道，未执行")
            return 255 to "no root channel"
        }
        return exec(prefix + " " + shQuote(command))
    }

    private fun shQuote(s: String): String = "'" + s.replace("'", "'\\''") + "'"

    // ---------------------------------------------------------------- 推文件

    /**
     * 9.294：无状态分块推文件。
     *
     * 每块都是独立的一次 binder 事务（自带 truncate 标记），所以 UserService 进程
     * 在两块之间换代 —— Shizuku 的 wrapper 会透明重连到新进程 —— 也不会丢状态：
     * 新进程照样按「首块截断、其余追加」把剩下的块写进去。旧的 fileOpen/fileWrite/
     * fileClose 三步协议在这种情况下只能抛 "fileOpen() 还没调用"（9.293 真机日志）。
     */
    fun pushFile(path: String, bytes: ByteArray, executable: Boolean = true): Pair<Int, String> {
        val r = pushFileRaw(path, bytes, executable)
        val why = buildString {
            if (r.second.isNotBlank()) append(r.second.take(200))
            lastPushInfo?.takeIf { it.isNotBlank() }?.let { if (isNotEmpty()) append(" · "); append(it.take(180)) }
        }
        trace("\$ push " + path + " " + bytes.size + " B" + (if (executable) " 0755" else " 0644"))
        trace(LogFmt.resultLine("push", r.first, why.ifBlank { null }))
        return r
    }

    /** 一次 ensureFiles 的读数：rc 非 0 即失败，pushed/skipped 只用于日志。 */
    data class EnsureReport(val rc: Int, val why: String, val pushed: Int, val skipped: Int)

    /**
     * 9.693（审计 L-11）：设备侧探活 —— 一条命令同时拿回 size / sha256 / 可执行位。
     * 返回 path -> (size, sha256, execBit)；只包含 ls 真实列出、且两段都能解析的项。
     * 任何一段失败都只是「没探到」，由调用方回落到正常推送，不在这里报错。
     */
    fun probeFiles(paths: List<String>): Map<String, Triple<Long, String, Boolean>> {
        if (paths.isEmpty()) return emptyMap()
        val q = paths.joinToString(" ") { shQuote(it) }
        val out = runCatching {
            exec("wc -c $q 2>/dev/null; echo ---; sha256sum $q 2>/dev/null; echo ---; ls -l $q 2>/dev/null").second
        }.getOrDefault("")
        val seg = out.replace("\r\n", "\n").split(Regex("(?m)^---$"))
        if (seg.size < 3) return emptyMap()
        val sizes = HashMap<String, Long>()
        for (line in seg[0].split("\n")) {
            val m = Regex("^\\s*(\\d+)\\s+(.+?)\\s*$").find(line) ?: continue
            sizes[m.groupValues[2]] = m.groupValues[1].toLongOrNull() ?: continue
        }
        val hashes = HashMap<String, String>()
        for (line in seg[1].split("\n")) {
            val m = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+?)\\s*$").find(line) ?: continue
            hashes[m.groupValues[2]] = m.groupValues[1].lowercase()
        }
        val execs = HashMap<String, Boolean>()
        for (line in seg[2].split("\n")) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size < 9) continue
            val mode = parts[0]
            if (mode.length != 10 || mode[0] != '-' && mode[0] != 'd') continue
            execs[parts.last()] = mode[3] == 'x'
        }
        val out2 = HashMap<String, Triple<Long, String, Boolean>>()
        for ((p, sz) in sizes) {
            val h = hashes[p] ?: continue
            out2[p] = Triple(sz, h, execs[p] ?: false)
        }
        return out2
    }

    /**
     * 9.693（审计 L-11）：只推与本地字节不一致的文件，其余靠一次探活跳过。
     * 每条链原先都是「rm -rf 目录 + 全量重推」（53361 ≈1.13 MB / 99235 ≈1.08 MB / 143204 ≈400 KB），
     * 命中缓存时整批只剩 1 次 exec、0 字节。size+sha256+执行位三者全等才算命中。
     */
    fun ensureFiles(items: List<Triple<String, ByteArray, Boolean>>): EnsureReport {
        if (items.isEmpty()) return EnsureReport(0, "", 0, 0)
        val probe = runCatching { probeFiles(items.map { it.first }) }.getOrDefault(emptyMap())
        var pushed = 0
        var skipped = 0
        for ((path, bytes, execBit) in items) {
            val want = sha256Hex(bytes)
            val got = probe[path]
            if (got != null && got.first == bytes.size.toLong() &&
                got.second.equals(want, ignoreCase = true) && (!execBit || got.third)
            ) {
                skipped++
                continue
            }
            val (rc, out) = pushFile(path, bytes, execBit)
            if (rc != 0) return EnsureReport(rc, "push $path failed: $out", pushed, skipped)
            pushed++
        }
        trace("\$ ensure pushed=" + pushed + " cached=" + skipped)
        return EnsureReport(0, "", pushed, skipped)
    }

    private fun pushFileRaw(path: String, bytes: ByteArray, executable: Boolean = true): Pair<Int, String> {
        val mode = if (executable) 493 else 420
        var attempt = 0
        while (true) {
            val svc = service ?: return -1 to (lastError ?: "UserService 未连接")
            var onDevice = -1L
            var err: String? = try {
                var parts = FilePush.plan(bytes.size)
                // 空文件也要落盘并按 mode chmod：plan() 会给一个 len=0 的首末块。
                if (parts.isEmpty()) parts = listOf(FilePush.Part(0, 0, true, true))
                for (p in parts) {
                    val chunk = if (p.len == bytes.size) bytes else bytes.copyOfRange(p.offset, p.offset + p.len)
                    onDevice = svc.filePut(path, chunk, p.truncate, if (p.last) mode else -1)
                }
                // 9.295：不信 binder 的「没抛异常」，以服务端 stat 出来的长度为准。
                // 9.294 真机就是「返回 0 但文件不存在」，deploy 的 mv 才报 ENOENT。
                lastPushInfo = "parts=" + parts.size + " ondev=" + onDevice + " want=" + bytes.size
                if (onDevice != bytes.size.toLong()) {
                    "short write: device has " + onDevice + " B, want " + bytes.size + " B"
                } else null
            } catch (t: Throwable) {
                lastPushInfo = "parts=? ondev=" + onDevice + " want=" + bytes.size + " exc=" + t
                t.toString()
            }
            // 9.644: 长度对了不等于能执行 —— 复用 PayloadExecProbe 的 chmod + test -x 探针，
            // 真正验证可执行位；不可执行时把 hint 带进错误并走同一套有界重试/兜底。
            if (err == null && executable) {
                val probeOut = exec(PayloadExecProbe.repairCommand(path)).second
                val st = PayloadExecProbe.parse(probeOut)
                lastPushInfo = (lastPushInfo ?: "") + " exec=" + (if (st.executable) "ok" else "FAIL") +
                    " chmod=" + st.chmodRc + " stat=" + st.stat.take(120)
                if (!st.executable) {
                    val hint = PayloadExecProbe.failureHint(st).ifBlank { "exec bit not confirmed" }
                    err = "not executable: " + hint +
                        " (chmod=" + st.chmodRc + " stat=" + st.stat.take(160) + ")"
                }
            }
            if (err == null) {
                lastExecError = null
                return 0 to ""
            }
            lastExecError = err
            if (attempt >= 2) {
                // 9.478: binder 侧一直回 0（设备上 stat 到 0 字节）时改走 shell 自己写：
                // base64 分块 >> 追加，最后 wc -c 校验，完全不经过 UserService.filePut。
                val viaShell = writeViaShell(path, bytes, executable)
                if (viaShell.first == 0) return viaShell
                return -1 to (err + " / shell fallback: " + viaShell.second)
            }
            // 换代后再推一遍：整份重写（首块 truncate=true），不会留下半截文件。
            // 9.295：给两次重试 —— 9.294 只重试一次，遇到「刚换代 + 首块丢失」就整条链挂掉。
            attempt++
            disconnect()
            val ctx = appContext ?: return -1 to err
            runCatching { connect(ctx, 3_000) }
        }
    }

    private fun b64(bytes: ByteArray): String =
        android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)

    /**
     * 9.655：pushFile 的强校验版本。pushFile 只核对长度与可执行位；同长度内容损坏仍然
     * 返回成功，随后被 chmod +x 直接执行。这里在推完后回读设备上 sha256sum，与本地字节
     * 的 SHA-256 比对，不一致就删掉残件并失败；设备缺 sha256sum 也算失败（不能盲跑）。
     */
    fun pushVerified(path: String, bytes: ByteArray, executable: Boolean = true): Pair<Int, String> {
        val r = pushVerifiedRaw(path, bytes, executable)
        trace("\$ verify " + path + " " + bytes.size + " B")
        trace(LogFmt.resultLine("verify", r.first, if (r.second.isNotBlank()) r.second.take(200) else "sha256 一致"))
        return r
    }

    private fun pushVerifiedRaw(path: String, bytes: ByteArray, executable: Boolean = true): Pair<Int, String> {
        val (rc, out) = pushFile(path, bytes, executable)
        if (rc != 0) return rc to out
        val want = sha256Hex(bytes)
        val got = exec("sha256sum " + shQuote(path) + " 2>/dev/null").second.trim().substringBefore(' ')
        if (got.length != 64) {
            lastPushInfo = (lastPushInfo ?: "") + " sha256=unavailable"
            return -1 to "sha256sum unavailable on device for $path"
        }
        if (!got.equals(want, ignoreCase = true)) {
            lastPushInfo = (lastPushInfo ?: "") + " sha256=MISMATCH want=$want got=$got"
            exec("rm -f " + shQuote(path) + " 2>/dev/null")
            return -1 to "sha256 mismatch on $path: want $want got $got"
        }
        lastPushInfo = (lastPushInfo ?: "") + " sha256=ok"
        return 0 to ""
    }

    /** 给其它组件用的 SHA-256（十六进制小写），避免各处重复实现。 */
    fun sha256HexOf(bytes: ByteArray): String = sha256Hex(bytes)

    private fun sha256Hex(bytes: ByteArray): String {
        val d = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        return d.joinToString("") { String.format("%02x", it) }
    }

    /**
     * 9.478：UserService 的 filePut 一直回 0 B 时的兜底写入。
     * 用 shell 自己的 base64 -d 分块追加，最后 wc -c 校验长度 —— 只信设备上真实字节数。
     */
    private fun writeViaShell(path: String, bytes: ByteArray, executable: Boolean): Pair<Int, String> {
        val mode = if (executable) 493 else 420
        val q = shQuote(path)
        val qdir = shQuote(path.substringBeforeLast('/'))
        val sb = StringBuilder(1 shl 16)
        sb.append("mkdir -p ").append(qdir).append(" || exit 11; : > ").append(q).append(" || exit 12; ")
        var off = 0
        var parts = 0
        while (off < bytes.size) {
            val end = minOf(off + 24 * 1024, bytes.size)
            sb.append("printf %s '").append(b64(bytes.copyOfRange(off, end)))
                .append("' | base64 -d >> ").append(q).append(" || exit 13; ")
            off = end
            parts++
        }
        // 9.644: chmod 失败必须用 || exit 立刻截断，不能被末尾 wc -c 的 0 退出码掩盖；
        // executable 时再显式 test -x，只有长度 + 可执行位都过才算成功。
        sb.append("chmod ").append(mode.toString(8)).append(" ").append(q).append(" || exit 14; ")
        if (executable) sb.append("test -x ").append(q).append(" || exit 15; ")
        sb.append("wc -c < ").append(q).append(" || exit 16")
        val (rc, out) = exec(sb.toString())
        val n = out.trim().lineSequence().lastOrNull()?.trim()?.toLongOrNull() ?: -1L
        lastPushInfo = "shell-b64 parts=" + parts + " ondev=" + n + " want=" + bytes.size + " rc=" + rc
        if (rc == 0 && n == bytes.size.toLong()) return 0 to ""
        var hint = ""
        if (executable) {
            // 失败时再跑一次可执行性探针，把 PayloadExecProbe 的定位 hint 带进返回文本。
            val st = PayloadExecProbe.parse(exec(PayloadExecProbe.repairCommand(path)).second)
            hint = PayloadExecProbe.failureHint(st)
            lastPushInfo = (lastPushInfo ?: "") + " probe=" + (if (st.executable) "ok" else "fail") + " hint=" + hint
        }
        return -1 to ("shell-b64 rc=" + rc + " size=" + n +
            (if (hint.isNotBlank()) " hint=" + hint else "") + " " + out.trim().take(120))
    }

    // ---------------------------------------------------------------- 读文件

    // ---------------------------------------------------------------- 流式执行

    /** 9.644：最近一次 tracked 流终止的结论（供审计/日志读回）。 */
    @Volatile
    var lastStreamTerminateInfo: String? = null
        private set

    class StreamSession internal constructor(
        val input: InputStream,
        private val exit: AtomicInteger,
        private val done: CountDownLatch,
        private val readEnd: ParcelFileDescriptor,
        private val trackedId: String? = null,
    ) {
        private val terminated = AtomicBoolean(false)

        fun exitCodeOrNull(): Int? = if (done.count == 0L) exit.get() else null

        /** 只关本地读端：既不终止远端命令，也不改退出码判定。 */
        fun close() {
            runCatching { input.close() }
            runCatching { readEnd.close() }
        }

        /**
         * 9.644：幂等终止。tracked 会话先让远端把该会话进程树 TERM 宽限后 KILL（按唯一 id +
         * pid 文件 + starttime/cmdline 校验，绝不盲杀无关 pid），再关本地 input/readEnd。
         * 远端失败只写日志与 lastStreamTerminateInfo，不向主流程抛异常。
         */
        fun terminate() {
            if (!terminated.compareAndSet(false, true)) return
            val id = trackedId
            if (id != null) {
                try {
                    terminateTracked(id)
                } catch (t: Throwable) {
                    noteTerminateFailure(id, t)
                }
            }
            close()
        }
    }

    private fun noteTerminateFailure(id: String, t: Throwable) {
        lastStreamTerminateInfo = "id=" + id + " exception=" + t
        runCatching { android.util.Log.w("ExtractKit", "stream terminate failed: " + lastStreamTerminateInfo) }
    }

    /** 在 uid 2000 的 shell 域执行远端终止脚本；只记录结果，不抛异常到调用方。 */
    internal fun terminateTracked(id: String): String {
        val cmd = StreamLifecycle.terminateCommand(id)
        val (rc, out) = exec(cmd)
        val report = StreamLifecycle.parseTerminateReport(out)
        val info = "id=" + id + " rc=" + rc + " result=" + report.result +
            " term=" + report.termSignaled + " kill=" + report.killSignaled + " fail=" + report.failed
        lastStreamTerminateInfo = info
        if (rc != 0 || !report.clean) {
            runCatching { android.util.Log.w("ExtractKit", "stream terminate incomplete: " + info + " out=" + out.take(200)) }
        }
        return info
    }

    /** 兼容旧调用：不带 tracked 的流保持原语义（close 只关本地）。 */
    fun stream(command: String): StreamSession? = stream(command, tracked = false)

    /**
     * 9.644：tracked=true 时会话由远端 wrapper 持 pid 文件登记，terminate() 可真正终
     * 止远端进程树；wrapper 不向 stdout/stderr 写任何内容并原样返回退出码。
     */
    fun stream(command: String, tracked: Boolean): StreamSession? {
        var svc = service
        if (svc == null || !isAlive()) {
            val ctx = appContext
            if (ctx != null) {
                runCatching { connect(ctx, 5_000) }
                svc = service
            }
        }
        if (svc == null) {
            lastExecError = "stream: not connected (" + (lastError ?: "no service") + ")"
            trace("流 " + shellExecLogLines(command, -1, lastExecError ?: "").first().removePrefix("\$ ").trim() + "  [未连接]")
            return null
        }
        val target = svc
        val id = if (tracked) StreamLifecycle.newId() else null
        val wire = if (id != null) StreamLifecycle.trackedCommand(id, command) else command
        // 流式命令也只打一次头；后续每一行由调用方（ExtractEngine.stream）原样进日志。
        trace(shellExecLogLines(command, 0, "").first().removeSuffix("  → rc=0（无输出）") + "  [流式，tracked=" + tracked + "]")
        val pipe = ParcelFileDescriptor.createPipe()
        val readEnd = pipe[0]
        val writeEnd = pipe[1]
        val input = ParcelFileDescriptor.AutoCloseInputStream(readEnd)
        val code = AtomicInteger(Int.MIN_VALUE)
        val done = CountDownLatch(1)

        Thread {
            try {
                code.set(target.execStream(wire, writeEnd))
            } catch (t: Throwable) {
                code.set(-1)
                lastExecError = "stream: " + t
            } finally {
                runCatching { writeEnd.close() }
                done.countDown()
            }
        }.apply {
            isDaemon = true
            name = "extract-stream"
        }.start()

        return StreamSession(input, code, done, readEnd, id)
    }
}

/**
 * 执行记录的排版（纯函数）：一条命令固定三段 —— `$ 命令` / `| 输出` / `> 结果`。
 * 排版细节全在 LogFmt，这里只负责取样：输出多于 3 行只留前两行与末行，
 * 避免一条命令把整个日志面板刷掉。
 */
internal fun shellExecLogLines(command: String, rc: Int, out: String): List<String> {
    val lines = out.split('\n').map { it.trimEnd() }.filter { it.isNotEmpty() }
    val head = "\$ " + LogFmt.commandLine(command)
    val result = LogFmt.resultLine("exec", rc, LogFmt.outCount(lines.size))
    if (lines.isEmpty()) return listOf(head, result)
    val body = if (lines.size <= 3) lines
    else listOf(lines[0], lines[1], "… 共 " + lines.size + " 行，只列首尾 …", lines[lines.size - 1])
    return listOf(head) + body.map { "| " + LogFmt.clip(it) } + result
}
