package com.extractkit.app

import android.app.Application
import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal const val SHIZUKU_PKG = "moe.shizuku.privileged.api"

/**
 * 9.338: 授权类失败一旦授权成功就该消失，否则横幅永远停在「需要授权」，
 * 看起来像「从 Shizuku 回来不会自动更新」。链路失败（self cell / CHAIN_STOP）不算。
 */
internal fun isAuthFail(reason: String): Boolean {
    val s = reason.lowercase()
    return s.contains("unauthorized") || s.contains("permission") || s.contains("auth") ||
        s.contains("shizuku") || reason.contains("授权")
}

/** Shizuku 的四种可用状态，决定了横幅文案与点击行为。 */
internal enum class ShellState { ABSENT, NO_PERM, GRANTED, CONNECTED }

internal enum class BannerAction { NONE, INSTALL_SHIZUKU, REQUEST_PERM, OPEN_MANAGER, SHOW_LOG }

internal data class Banner(
    val title: String,
    val sub: String,
    val accent: Long,
    val action: BannerAction,
)

/** 纯函数，便于单测：把内部状态翻译成横幅。 */
internal fun bannerFor(
    shell: ShellState,
    rooted: Boolean,
    busy: Boolean,
    stage: String,
    lastFail: String?,
    /**
     * 9.384：本次开机已经成功过一次（prefs 里 last_ok_boot == 当前 boot_id）。
     * 成功一次后 UAF 资源就用掉了，同一次开机重跑没有意义，而且 Shizuku 掉线
     * 也改变不了「已经 root」这个事实 —— 所以它要压过「未检测到 Shizuku」。
     */
    succeededThisBoot: Boolean = false,
    okManagerPkg: String? = null,
    /** 状态栏一次性提示（Shizuku 权限没通过之类），不产生 run、不写日志文件。 */
    notice: String? = null,
): Banner = when {
    busy -> Banner("执行中", stage.ifBlank { "正在准备…" }, 0xFF9A6A00, BannerAction.SHOW_LOG)
    // 门口拒绝优先于上一次的失败：notice 的来源是「这一次点了但什么都没跑」，
    // 它必须压过陈旧的 lastFail，否则用户看到的是上一轮的失败原因（m01283 第 1/3 条）。
    notice != null -> Banner(
        "无法开始",
        notice,
        0xFF9A6A00,
        // 只有「权限没过」才让点一下去修权限；表未命中 / 未标定这类门口提示点了也没用（不建 run、无日志可看）。
        when (shell) {
            ShellState.ABSENT -> BannerAction.INSTALL_SHIZUKU
            ShellState.NO_PERM -> BannerAction.REQUEST_PERM
            else -> BannerAction.NONE
        },
    )
    // 失败但还没拿到 shell 上下文：点状态栏先申请授权，别直接甩一屏日志
    // 失败优先：本次跑失败了就报失败，不能因为「设备本来就有 root」显示成
    // 已提权（那是上一次或别的来源的 root）。
    lastFail != null && shell != ShellState.CONNECTED ->
        Banner("需要授权", "点这里打开 Shizuku 授权，回来自动刷新", 0xFF9A6A00, BannerAction.REQUEST_PERM)
    lastFail != null -> Banner("未成功", lastFail, 0xFFC2410C, BannerAction.SHOW_LOG)
    rooted -> Banner("已提权", "su 可用，点这里打开管理器", 0xFF12A150, BannerAction.OPEN_MANAGER)
    succeededThisBoot -> Banner(
        "已提权",
        if (okManagerPkg.isNullOrBlank()) "本次开机已成功，重启前不用再跑"
        else "本次开机已成功，点这里打开管理器",
        0xFF12A150,
        if (okManagerPkg.isNullOrBlank()) BannerAction.NONE else BannerAction.OPEN_MANAGER,
    )
    shell == ShellState.ABSENT ->
        Banner("环境受限", "未检测到 Shizuku，点这里安装", 0xFF9A6A00, BannerAction.INSTALL_SHIZUKU)
    shell == ShellState.NO_PERM ->
        Banner("需要授权", "点这里打开 Shizuku 授权，回来自动刷新", 0xFF9A6A00, BannerAction.REQUEST_PERM)
    else -> Banner("就绪", "点下方按钮开始", 0xFF12A150, BannerAction.NONE)
}

internal fun shouldAutoOpenManager(ok: Boolean, rooted: Boolean, pkg: String?): Boolean =
    ok && rooted && !pkg.isNullOrBlank()

/**
 * 一次 binder 探测的三个结果 → 四态（纯函数，便于单测）。
 * 点「开始提权」的门口判据与 refresh() 共用这一份逻辑，避免两处判得不一样。
 */
internal fun shellStateOf(alive: Boolean, granted: Boolean, connected: Boolean): ShellState = when {
    !alive -> ShellState.ABSENT
    !granted -> ShellState.NO_PERM
    connected -> ShellState.CONNECTED
    else -> ShellState.GRANTED
}

/**
 * 9.588：成功判定收口 —— 只看 /proc/modules 里有没有 ksud/kernelsu 内核模块。
 * 取代原先读内核 package_name / mgr_registered 回读那套（读不回就把成功误判成 unverified）。
 * 纯函数，便于单测；入参是 cat /proc/modules 的全文。
 */
internal fun ksudModuleLoadedFromProc(procModules: String): Boolean =
    procModules.lineSequence()
        .map { it.substringBefore(' ').trim() }
        .any { name ->
            name == "kernelsu" || name == "ksu" || name == "ksud" ||
            name == "kernelsu_lkm" || name.startsWith("kernelsu_") || name.startsWith("ksu_")
        }

/** Distinguishes a real module list from a failed binder/shell read. */
internal enum class ModuleObservation { LOADED, ABSENT, UNKNOWN }

/** A zero exit with non-blank /proc/modules is evidence; an exception text with exit -1 is not. */
internal fun classifyProcModulesRead(exitCode: Int, output: String): ModuleObservation = when {
    exitCode != 0 -> ModuleObservation.UNKNOWN
    ksudModuleLoadedFromProc(output) -> ModuleObservation.LOADED
    output.isBlank() -> ModuleObservation.UNKNOWN
    else -> ModuleObservation.ABSENT
}

/** The one success verdict for every chain: a ksud/kernelsu module is present in /proc/modules. */
internal fun ksudModuleIsSuccess(state: ModuleObservation): Boolean = state == ModuleObservation.LOADED

/** ABSENT and UNKNOWN are both uncertified; neither a chain marker nor another root probe replaces the module read. */
internal fun ksudModuleFailureReason(state: ModuleObservation): String? = when (state) {
    ModuleObservation.LOADED -> null
    ModuleObservation.ABSENT -> "/proc/modules 未见 ksud 模块"
    ModuleObservation.UNKNOWN -> "/proc/modules 无法读取，未能确认 ksud 模块"
}

/**
 * Like awaitKsudModuleLoaded, but never turns an unreadable /proc/modules into “module absent”.
 * The final probe decides ABSENT; a failed final transport is UNKNOWN even if earlier reads worked.
 */
internal suspend fun observeKsudModule(waitMs: Long, intervalMs: Long = 150L): ModuleObservation =
    withContext(Dispatchers.IO) {
        val deadline = System.nanoTime() + waitMs.coerceAtLeast(0L) * 1_000_000L
        var last = ModuleObservation.UNKNOWN
        while (true) {
            // A binder exception is missing evidence, not an empty module list.
            // Cancellation must escape immediately instead of being classified as a read failure.
            val read = try { Shell.exec("cat /proc/modules 2>/dev/null") } catch (ce: CancellationException) { throw ce } catch (_: Throwable) { null }
            last = if (read == null) ModuleObservation.UNKNOWN
            else classifyProcModulesRead(read.first, read.second)
            if (last == ModuleObservation.LOADED || System.nanoTime() >= deadline) return@withContext last
            kotlinx.coroutines.delay(intervalMs.coerceAtLeast(1L))
        }
        @Suppress("UNREACHABLE_CODE") ModuleObservation.UNKNOWN
    }

/**
 * 9.646: 98260 的 child report 早于 ksud 完成加载；只读一次 /proc/modules 会把「uid0 已成功、
 * 模块正在装载」误报成缺模块。等待上限内按固定间隔重读；取消由 delay 原样上抛。
 */
internal suspend fun awaitKsudModuleLoaded(waitMs: Long, intervalMs: Long = 150L): Boolean =
    observeKsudModule(waitMs, intervalMs) == ModuleObservation.LOADED

internal fun backendOf(
    prefCalib: Boolean,
    wacom: Boolean = false,
    wacomMode: String = "tracefs",
    ek: Boolean = false,
    ek99235: Boolean = false,
    ek99491TracefsRaw: Boolean = false,
    ek98937: Boolean = false,
): String =
    when {
        ek98937 -> "CVE-2026-98937 · GhostLock 自适应引擎"
        ek99491TracefsRaw -> "CVE-2026-99491 · 99491 tracefs raw 分支"
        // 与 start() 的路由顺序保持一致：98937 > raw(已禁用) > CALIB > 53361 > 99235 > wacom > 默认。
        prefCalib -> "CVE-2026-98937 · perf 标定"
        ek -> "CVE-2026-53361 · 内核提权链"
        ek99235 -> "CVE-2026-99235 · tracefs hist UAF"
        wacom -> "CVE-2026-99491 · tracefs 分支"
        else -> "CVE-2026-98260 · posix timer UAF"
    }

/**
 * 首页的执行宿主：环境探测、Shizuku 授权、跑链、失败原因、成功后跳管理器。
 * 逻辑放 ViewModel 里，旋转屏幕/切后台都不会把正在跑的链丢掉。
 */
internal class RunModel(app: Application) : AndroidViewModel(app) {

    private val store = LogStore(app)

    private val engine = ExtractEngine(app, ::log, ::stage)

    var shellState by mutableStateOf(ShellState.ABSENT)
        private set
    var rooted by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set

    /** 门口判据（Shizuku 权限 / 可跑判据）正在探测：此时再点按钮不叠加第二次探测。 */
    private var gating = false
    var stage by mutableStateOf("")
        private set
    var lastFail by mutableStateOf<String?>(null)
        private set

    /** 只在状态栏显示的提示（点「开始提权」时权限/可跑判据没过）：不建 run、不写日志文件、不碰设备。 */
    var notice by mutableStateOf<String?>(null)
        private set

    /** 9.384：本次开机已经成功过一次 —— 由 prefs 的 boot_id 决定，不看 Shizuku。 */
    var succeededThisBoot by mutableStateOf(false)
        private set

    /** 9.384：上次成功时用的管理器包名，Shizuku 不在时也能直接把它拉起来。 */
    var okManagerPkg by mutableStateOf<String?>(null)
        private set

    val logs = mutableStateListOf<String>()

    /** 成功后要打开的包名；Activity 消费后置空。 */
    var openManager by mutableStateOf<String?>(null)
        private set

    val banner: Banner
        get() = bannerFor(shellState, rooted, busy, stage, lastFail, succeededThisBoot, okManagerPkg, notice)

    /** 9.384：这次开机「已提权」只往日志里写一次。 */
    private var bootSuccessLogged = false

    /** 只有点过「开始提权」才落盘；平时打开软件不生成日志文件。 */
    private var persistLogs = false

    /** ON_RESUME / 授权回调会连发 refresh；单飞去重，避免重复探测与日志洪泛。 */
    private var refreshJob: Job? = null

    fun log(line: String) {
        ringAppend(logs, line, 600)
        if (persistLogs) store.append(line)
    }

    /** 当前三段中的哪一段（推文件 / 跑链 / 查模块）。引擎与链只上报细粒度进度，段由这里加前缀。 */
    private var phase: RunPhase? = null

    private fun stage(text: String) {
        stage = phase?.let { it.label + " · " + text } ?: text
    }

    /** 段只往前走，不回退：CALIB 链在 ② 里再调一次 engine.run，引擎开头的 ① 不应把标签拽回去。 */
    private fun markPhase(p: RunPhase) {
        val cur = phase
        if (cur != null && p.ordinal < cur.ordinal) return
        phase = p
        stage = p.label
    }

    /**
     * 9.588：Model 层统一成功判据 —— 直接读 /proc/modules 看 ksud/kernelsu 模块在不在。
     * 所有链路共用；不再依赖内核 package_name / mgr_registered 回读。
     */
    private suspend fun moduleObservation(waitMs: Long = 0L): ModuleObservation = observeKsudModule(waitMs)

    /**
     * Final verdict shared by every running chain. Engine markers, uid, manager registration and
     * cmd exit codes are diagnostic only. Always probe the module list, even after an engine failure.
     */
    private suspend fun settleOnModule(
        managerPkg: String?,
        /** 链自己交回的结果：它失败了就把它的原因当原因，不能让「/proc/modules 没 ksud」顶替。 */
        chain: Outcome? = null,
        waitMs: Long = 2_000L,
    ): Boolean {
        markPhase(RunPhase.CHECK)
        val state = moduleObservation(waitMs)
        // 每次落定裁决都推进代次：并发中的 refresh() 只能写比它更早的观测。
        verdictSeq++
        settledThisRun = true
        val loaded = ksudModuleIsSuccess(state)
        rooted = loaded
        // 三层口径（用户口径 ③④⑤）：
        //   链没跑完 / 链自己失败 → 报链原因（R0..R13、payload_tampered、ENOEXEC…）；
        //   uid=0 拿到了但模块不在 → 这才是「管理器未成功注册」；
        //   读不到 /proc/modules → 说读不到，别说没注册。
        lastFail = when {
            loaded -> null
            chain != null && !chain.ok -> chainFailureText(chain.stage, chain.detail)
            state == ModuleObservation.ABSENT -> managerNotRegisteredText()
            else -> moduleUnknownText()
        }
        if (loaded) {
            cleanupTmpAfterRoot()
            if (!managerPkg.isNullOrBlank()) openManager = managerPkg
            // 9.668: 所有链路共用同一成功判据，也在同一处落盘 boot 级成功记录；
            // 之前只有通用链 / EK-CALIB 写 last_ok_boot，其它独立链成功后重开 App 会显示未成功。
            val app = getApplication<Application>()
            val bootId = ExtractEngine.localBootId()
            if (bootId.isNotEmpty()) {
                val editor = app.getSharedPreferences("run", Context.MODE_PRIVATE).edit()
                    .putString("last_ok_boot", bootId)
                if (!managerPkg.isNullOrBlank()) editor.putString("last_ok_manager", managerPkg)
                editor.apply()
                okManagerPkg = managerPkg?.takeIf { it.isNotBlank() } ?: okManagerPkg
                succeededThisBoot = true
            }
        } else {
            log("! 失败原因：" + lastFail)
        }
        return loaded
    }


    /** 探测一次环境；从管理器/标定页回来、授权回调后都要调。 */
    fun refresh() {
        if (refreshJob?.isActive == true) return
        refreshJob = viewModelScope.launch {
            val gen = runSeq
            val vgen = verdictSeq
            val state = withContext(Dispatchers.IO) {
                shellStateOf(Shell.alive(), Shell.granted(), Shell.connected())
            }
            shellState = state
            // 授权恢复后把「Shizuku 未授权/未检测到」那条门口提示擦掉；链路级提示（表未命中、未标定）保留。
            if (notice?.let { isAuthFail(it) } == true &&
                (state == ShellState.GRANTED || state == ShellState.CONNECTED)
            ) {
                notice = null
            }
            // 9.338: 授权成功后清掉授权类失败，横幅才会自己转绿；链路失败保留当证据
            if (state == ShellState.CONNECTED && !busy && runSeq == gen) {
                val stale = lastFail
                if (stale != null && isAuthFail(stale)) lastFail = null
            }
            if (state == ShellState.GRANTED) {
                // 授权了但还没连上，顺手连一次，省得用户点按钮才等
                withContext(Dispatchers.IO) { runCatching { Shell.connect(getApplication()) } }
                if (Shell.connected()) shellState = ShellState.CONNECTED
            }
            // 9.668: 链路运行期间 refresh() 可能与 start() 并发，不能用一次 su 探测覆盖
            // 本轮刚得出的 rooted 判定（成功后 Shell 断开时会把已提权翻回未就绪）。
            if (!busy) {
                val probed = if (shellState == ShellState.CONNECTED) {
                    withContext(Dispatchers.IO) { runCatching { engine.hasRootNow() }.getOrDefault(false) }
                } else {
                    // Shizuku 不可用时退回直接问 su（KSU 已接管的情况）
                    withContext(Dispatchers.IO) { runCatching { probeSuDirectly() }.getOrDefault(false) }
                }
                // 探测期间可能已有 start() 开跑或跑完（runSeq 变化）；只有代次未变才允许写 rooted。
                // 若期间 settleOnModule 已给出本轮裁决（verdictSeq 变化），不得用探测值覆盖。
                if (!busy && runSeq == gen && verdictSeq == vgen) rooted = probed
            }
            // 9.384：boot 级成功记录。直接读 /proc（不经 Shizuku），这样 Shizuku
            // 没启动/没授权时首页也不再喊「环境受限」，而是显示这次开机已经提权。
            val prefs = getApplication<Application>()
                .getSharedPreferences("run", android.content.Context.MODE_PRIVATE)
            val okBoot = prefs.getString("last_ok_boot", null)
            val nowBoot = withContext(Dispatchers.IO) { ExtractEngine.localBootId() }
            // 只有期间没有新的落定裁决才用这次读取覆盖 boot 成功态，否则会盖掉刚写入的成功记录。
            if (verdictSeq == vgen) {
                okManagerPkg = prefs.getString("last_ok_manager", null)?.takeIf { it.isNotBlank() }
                succeededThisBoot = !okBoot.isNullOrBlank() && okBoot == nowBoot
                if (succeededThisBoot && !bootSuccessLogged) {
                    bootSuccessLogged = true
                    log("\u00b7 this boot is already rooted (boot_id=" + nowBoot.take(8) + "); no Shizuku needed")
                }
            }
            // 注意：不要因为「su 现在能用」就把刚才的失败擦掉（那是上一次诊断的证据）
            if (AppState.needsReprobe) {
                AppState.needsReprobe = false
                log("· env changed, re-probing")
            }
        }
    }

    /**
     * 点横幅的那一刻必须「有反应」：
     *  - binder 没起来（Shizuku 没点启动）→ 直接打开 Shizuku，让用户点 Start；
     *  - binder 正常 → 拉系统授权弹窗，2.5 s 没弹出来（部分 ROM）就打开 Shizuku 手动授权。
     * 返回时 Activity 的 ON_RESUME 会再 refresh 一次，授权状态自动更新。
     */
    fun requestPermission() {
        val alive = runCatching { Shell.alive() }.getOrDefault(false)
        if (!alive) {
            log("! shizuku service is not running; opening Shizuku so you can start it")
            stage = "Shizuku 未运行"
            openApp = SHIZUKU_PKG
            return
        }
        Shell.requestPermission()
        log("· shizuku auth requested; allow the prompt (or grant it inside Shizuku)")
        stage = "等待 Shizuku 授权"
        viewModelScope.launch {
            var ok = false
            for (i in 0 until 10) {
                ok = runCatching { Shell.granted() }.getOrDefault(false)
                if (ok) break
                kotlinx.coroutines.delay(250)
            }
            if (!ok) {
                log("· no grant yet; opening Shizuku for a manual allow")
                openApp = SHIZUKU_PKG
            }
            refresh()
        }
    }

    fun consumeOpenManager(): String? {
        val pkg = openManager
        openManager = null
        return pkg
    }


    /** 当前进程装不下 Shizuku 的授权弹窗时，由 Activity 负责把它拉到前台。 */
    var openApp by mutableStateOf<String?>(null)
        private set

    fun consumeOpenApp(): String? {
        val pkg = openApp
        openApp = null
        return pkg
    }

    private var runSeq = 0

    /** settleOnModule 的代次：refresh() 捕获后若已推进，就不得覆盖本轮裁决写下的状态。 */
    private var verdictSeq = 0

    /** 本轮 start() 是否已经由 settleOnModule 落定裁决；落定后 finally 不再用 su 探测去 refresh。 */
    private var settledThisRun = false

    /** 9.644：当前提权运行的 Job，取消入口与 onCleared 都靠它真正 cancel 协程。 */
    private var runJob: Job? = null

    /**
     * 9.644：取消当前运行。只 cancel 协程（链路循环里的 ensureActive 会抛
     * CancellationException），不碰 UI；若没有活动任务只记一行日志。
     */
    fun cancelCurrentRun() {
        val job = runJob
        if (job == null || !job.isActive) {
            log("· cancel ignored: no active run")
            return
        }
        log("! cancel requested: terminating current run")
        stage = "正在取消…"
        job.cancel(CancellationException("user cancelled current run"))
    }

    override fun onCleared() {
        cancelCurrentRun()
        super.onCleared()
    }

    /**
     * 提权成功后，若开启「安全模式」则清空 /data/local/tmp 内容以减少痕迹：
     * 用 su 执行（此刻已拿到 root），保留目录本身及其 1777 权限。
     */
    private suspend fun cleanupTmpAfterRoot() {
        // 9.557：只有开启「安全模式」才清理；关着就什么都不动。
        val enabled = runCatching {
            getApplication<Application>()
                .getSharedPreferences("run", android.content.Context.MODE_PRIVATE)
                .getBoolean("safe_mode", false)
        }.getOrDefault(false)
        if (!enabled) {
            // safe mode off is the default; do not spam the per-run log
            return
        }
        // 9.562 (m53171)：裸 su -c 走 UserService 的 PATH，KSU 的 su 不在其中 => rm 没跑；
        // 末尾 echo CLEANUP_DONE 让返回码恒为 0，日志一直假成功。改用 execRoot。
        withContext(Dispatchers.IO) {
            runCatching {
                if (Shell.probeRoot(force = true) == null) {
                    log("[cleanup] no root channel; tmp NOT cleared")
                    return@runCatching
                }
                // Never wipe the whole /data/local/tmp: other chains keep their harness,
                // profile and in-flight token files there. Remove only artifacts this app owns.
                // Files only: never remove a chain directory, because a resident payload
                // (98260 pause / 98937 relay) still reads files under its own dir after root.
                val owned = listOf(
                    "/data/local/tmp/ksu_stage.out", "/data/local/tmp/rooted",
                    "/data/local/tmp/uaf_progress", "/data/local/tmp/credchild",
                    "/data/local/tmp/credinfo", "/data/local/tmp/ek53361_slide",
                    "/data/local/tmp/cve53361_slide",
                    "/data/local/tmp/extract-kit/root_uid", "/data/local/tmp/extract-kit/ksu_params",
                    "/data/local/tmp/extract-kit/device.cfg", "/data/local/tmp/extract-kit/mgr_registered",
                )
                // Shell.execRoot() shQuote()s the whole command, so keep paths bare here.
                val rmScript = owned.joinToString(" ")
                val (code, out) = Shell.execRoot("rm -rf -- " + rmScript)
                val (_, remain) = Shell.execRoot("ls -A /data/local/tmp 2>/dev/null | head -20")
                log("[cleanup] cleared rc=" + code + " out=[" + out.take(120) + "] remain=[" + remain.take(160) + "]")
            }
        }
    }

    /** 门口判据通过后要跑的那条链，以及一次探测拿到的内核版本。 */
    private data class RunPlan(val kind: ChainKind, val kernel: String)

    /**
     * 点「开始提权」。
     *
     * 用户口径：先读一遍 Shizuku 权限，不通过只在状态栏说一句 —— 不建 run、不写日志文件、
     * 不碰设备、不改 rooted/lastFail；通过之后才按四段跑：
     * ① 推送文件 → ② 执行提权 → ③ 检查管理器注册（/proc/modules）。
     * 可跑判据也在门口：该链内置表里有这颗内核，或这颗内核已经标定成功。
     */
    fun start(managerPkg: String?) {
        if (busy || gating) return
        gating = true
        // 9.644: LAZY 保证 runJob 先赋值再启动协程体，cancelCurrentRun/onCleared 不会漏掉它。
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val app = getApplication<Application>()
            val plan = try {
                preflight(app, managerPkg)
            } catch (t: Throwable) {
                notice = "准备阶段失败：" + (t.message ?: t.javaClass.simpleName)
                null
            } finally {
                gating = false
            }
            if (plan == null) {
                // 门口没过：只留在状态栏，不进日志文件、不建 run#N。
                busy = false
                stage = ""
                return@launch
            }
            beginRun(app, plan, managerPkg)
        }
        runJob = job
        job.start()
    }

    /**
     * 门口的三件事：Shizuku 权限、可跑判据、内核版本。任一条不过就写 notice 返回 null。
     * 三个 binder/latch 调用全部在 IO 上（Shell.connect 会 post 到主 looper 再 latch.await，主线程自锁）。
     */
    private suspend fun preflight(app: Application, managerPkg: String?): RunPlan? {
        val state = withContext(Dispatchers.IO) {
            shellStateOf(Shell.alive(), Shell.granted(), Shell.connected())
        }
        shellState = state
        when (state) {
            ShellState.ABSENT -> {
                notice = "未检测到 Shizuku：本次没有跑任何链路。点这里安装/启动它，再点开始提权"
                return null
            }
            ShellState.NO_PERM -> {
                notice = "Shizuku 未授权：本次没有跑任何链路。点这里授权，回来自动刷新"
                return null
            }
            ShellState.GRANTED -> {
                val ok = withContext(Dispatchers.IO) {
                    runCatching { engine.ensureShell() }.getOrDefault(false)
                }
                if (!ok) {
                    notice = "Shizuku 已授权但服务连不上：本次没有跑任何链路（" +
                        (Shell.error() ?: "unknown") + "）"
                    return null
                }
                shellState = ShellState.CONNECTED
            }
            ShellState.CONNECTED -> Unit
        }
        // m01774：门口一过就把执行留痕打开 —— 从这一刻开始，设备上每一条命令的 rc 与输出都进日志
        // （含后面 uname -r、门口读 /proc/modules、被门口拒掉之前跑过的那几条）。
        persistLogs = true
        Shell.setTracer(::log)
        log("== 门口 == Shizuku " + shellState.name + " 可用，开始预检；还没有跑任何链路")
        val kernel = withContext(Dispatchers.IO) {
            runCatching { Shell.exec("uname -r").second.trim() }.getOrDefault("")
        }
        if (kernel.isBlank()) {
            notice = "读不到内核版本（uname -r 无输出）：本次没有跑任何链路"
            return null
        }
        val kind = selectedChain(app)
        val notRunnable = ChainGate.reason(app, kind, kernel)
        if (notRunnable != null) {
            notice = notRunnable
            return null
        }
        // 选没选根管理器同样是起跑前就能说清的事（不是执行期资源）：模块已经在 /proc/modules 里
        // 时不需要它，其余情况没有管理器就装不了 ksud，没必要跑一轮再报「未成功注册」。
        if (managerPkg.isNullOrBlank() && kind != ChainKind.EK98937) {
            val loaded = withContext(Dispatchers.IO) {
                runCatching { moduleObservation(0L) == ModuleObservation.LOADED }.getOrDefault(false)
            }
            if (!loaded) {
                notice = "没选根管理器：长按管理器那一行先选一个；本次没有跑任何链路"
                return null
            }
        }
        notice = null
        return RunPlan(kind, kernel)
    }

    /** 路由顺序与 backendOf() 的标签顺序一致：98937 > CALIB > 53361 > 99235 > 99491(wacom) > 默认 uid0。 */
    private fun selectedChain(app: Application): ChainKind {
        val b = app.getSharedPreferences("backend", Context.MODE_PRIVATE)
        return when {
            b.getBoolean("useEk98937", false) -> ChainKind.EK98937
            b.getBoolean("useCALIB", false) -> ChainKind.CALIB
            b.getBoolean("useEk53361", false) -> ChainKind.EK53361
            b.getBoolean("useEk99235", false) -> ChainKind.EK99235
            b.getBoolean("useEk99491tracefs", false) -> ChainKind.EK99491
            else -> ChainKind.UID0
        }
    }

    /** 门口过了才动状态：从这里开始才有 run#N、日志文件、busy 与 rooted 复位。 */
    private suspend fun beginRun(app: Application, plan: RunPlan, managerPkg: String?) {
        // 点「开始提权」才开始记日志（含新建文件），打开软件时不生成
        persistLogs = true
        Shell.setTracer(::log)
        lastFail = null
        busy = true
        settledThisRun = false
        rooted = false
        phase = RunPhase.PREPARE
        stage = RunPhase.PREPARE.label
        val rid = ++runSeq
        // 本轮的 Job：finally 里要和 runJob 比同一性，别把下一轮的 job 误清。
        val selfJob: Job? = runJob
        log("· run#" + rid + " start (chain=" + plan.kind.name + ", kernel=" + plan.kernel + ")")
        try {
            // A live module already satisfies the one success condition; no exploit or manager
            // registration is needed. The detected package is optional (only used to open it).
            if (moduleObservation() == ModuleObservation.LOADED) {
                if (settleOnModule(managerPkg, waitMs = 0L)) {
                    log("✓ /proc/modules 已有 ksud，无需重跑链路")
                }
                return
            }
            if (managerPkg.isNullOrBlank() && plan.kind != ChainKind.EK98937) {
                lastFail = "没选根管理器：长按管理器那一行先选一个"
                return
            }
            when (plan.kind) {
                ChainKind.EK98937 -> runEk98937(managerPkg, plan.kernel)
                ChainKind.CALIB -> runCalib(managerPkg.orEmpty(), plan.kernel)
                ChainKind.EK53361 -> runEk53361(managerPkg.orEmpty(), plan.kernel)
                ChainKind.EK99235 -> runEk99235(managerPkg.orEmpty(), plan.kernel)
                // 99491 的放行与字节选择在引擎里（它按 useEk99491tracefs 走 wacom 分支）。
                ChainKind.EK99491, ChainKind.UID0 -> runUid0(managerPkg, plan.kernel)
            }
        } catch (ce: CancellationException) {
            // 9.644: 取消不是失败，必须原样重抛给协程框架；状态记清楚，busy 由 finally 复位。
            lastFail = "已取消"
            log("! run#" + rid + " cancelled")
            throw ce
        } catch (t: Throwable) {
            lastFail = t.message ?: t.javaClass.simpleName
            log("! exception: " + (t.message ?: t.javaClass.simpleName))
        } finally {
            // 先关留痕：本轮之后刷新探测打的命令不该混进这一轮的日志。
            Shell.setTracer(null)
            if (runJob === selfJob) runJob = null
            busy = false
            stage = ""
            phase = null
            persistLogs = false          // 下一轮 start() 再打开，避免常驻写盘
            // 不要无条件 refresh：它会用 hasRootNow() 覆盖本轮判定
            // （成功后 Shell 断开时会把「已提权」翻回「未就绪」）。
            // 本轮已由 settleOnModule 裁决（含提前返回的“模块已在”分支）就不再探测覆盖。
            if (!settledThisRun && !rooted) refresh()
        }
    }

    /** 默认链 / wacom 链共用：都由引擎决定 payload、cfg 与 warm-up。 */
    private suspend fun runUid0(managerPkg: String?, kernel: String) {
        val app = getApplication<Application>()
        val safeMode = app.getSharedPreferences("run", Context.MODE_PRIVATE)
            .getBoolean("safe_mode", false)
        log("· manager: " + managerPkg)
        log("· kernel: " + kernel)
        log("==== start: one-tap extract (uid0) ====")
        if (safeMode) log("· safe mode: on")
        // 9.445: one tap = one run.
        // The automatic retry never bought anything: exp.bootid is written before
        // arming, so fire_guard() refuses the second round on the same boot
        // ("boot ... already ran a fire run") and the App mapped that to PARKED -
        // a misleading log that looked like an anchor was parked.
        val outcome = withContext(Dispatchers.IO) {
            engine.run(Modes.byId("chain_uid0"), false, ::log, managerPkg, safeMode, onPhase = ::markPhase)
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        if (outcome.stage.endsWith(":PARKED")) {
            log("! 本次开机已尝试过一次且失败；本次开机只允许触发一次，请重启手机后再试")
        }
        if (outcome.detail.isNotBlank()) log(outcome.detail)
        if (settleOnModule(managerPkg, outcome)) log("✓ /proc/modules 已有 ksud；open manager")
    }

    /** EK-98937（GhostLock 原生引擎）独立链路：提权与 ksud 装载由原生引擎完成，成败统一由 /proc/modules 判定。 */
    private suspend fun runEk98937(managerPkg: String?, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: EK-98937 (GhostLock native engine) ====")
        log("· kernel: " + kernel)
        val outcome = withContext(Dispatchers.IO) {
            Ek98937.run(app, kernel, ::log, ::stage, onPhase = ::markPhase)
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        if (outcome.detail.isNotBlank()) log(outcome.detail)
        if (settleOnModule(managerPkg, outcome)) log("✓ /proc/modules 已有 ksud；open manager")
    }

    private suspend fun runEk99235(managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: EK-99235 (tracefs hist UAF -> five writes -> 99491 stage) ====")
        log("· manager: " + managerPkg)
        log("· kernel: " + kernel)
        // 9.540: 开箱即用 —— 99235 直接走 53361 引擎 kaslrleak 运行时算 slide，
        // 不依赖 ek-calib / device.cfg 预标定（未标定的内核那条路会白跑一趟）。
        val outcome = withContext(Dispatchers.IO) {
            Ek99235.run(app, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase)
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        if (outcome.detail.isNotBlank()) log(outcome.detail)
        if (settleOnModule(managerPkg, outcome)) log("✓ /proc/modules 已有 ksud；open manager")
    }

    private suspend fun runEk53361(managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: EK-53361 (manager so -> extractko -> loadko) ====")
        log("· manager: " + managerPkg)
        log("· kernel: " + kernel)
        // 9.477: run() 内部是阻塞式（push 资产 + 死等 shell 输出，最长 30 分钟）。
        // 之前直接跑在 viewModelScope(Main) 上 ⇒ 整条链期间主线程被占死 = ANR「app 未响应」。
        val outcome = withContext(Dispatchers.IO) {
            Ek53361.run(app, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase)
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        if (outcome.detail.isNotBlank()) log(outcome.detail)
        if (settleOnModule(managerPkg, outcome)) log("✓ /proc/modules 已有 ksud；open manager")
    }

    private suspend fun runCalib(managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: CVE-2026-98937 calibrate -> CVE-2026-98260 inject ====")
        log("· manager: " + managerPkg)
        log("· kernel: " + kernel)

        // 同一次开机只能安全跑一次（UAF 是一次性资源；注入成功后还会留下驻留进程 + 僵尸）。
        // EK-CORE 分支由 ExtractEngine 判；EK-CALIB 走自己的前置流程，必须自己判一次。
        val bootId = withContext(Dispatchers.IO) {
            runCatching { Shell.exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null").second.trim() }
                .getOrDefault("")
        }
        val prefs = app.getSharedPreferences("run", Context.MODE_PRIVATE)
        val lastOk = prefs.getString("last_ok_boot", null)
        if (bootId.isNotEmpty() && bootId == lastOk) {
            log("[guard] already succeeded this boot (boot_id=" + bootId.take(8) + "); refuse repeat run")
            lastFail = "本次开机已经成功过一次；同一颗内核一次开机只跑一次，重启后再试"
            return
        }
        log("[guard] boot_id=" + bootId.take(8).ifEmpty { "?" } + " lastOk=" + (lastOk?.take(8) ?: "none"))

        // 9.7xx: tracefs 放行度探测 + 事件自检原先无条件跑在关键路径上（3–4 次往返、
        // 一次 push 脚本），结果只进日志、不决定成败。现在挪到标定失败的兜底分支：
        // 标定成功时它们纯属噪声，失败时才是解释「为什么退到 call_site 注入」的证据。
        markPhase(RunPhase.EXEC)
        stage = "标定（自有）"
        val own = withContext(Dispatchers.IO) { EkCalib.calibrateOwn(app, ::log) }
        val slideHex: String?
        if (own == null) {
            slideHex = null
            val allowed = EkCalib.tracefsAllowed(app)
            stage = "事件自检"
            val preflightOk = EkCalib.preflight(app, ::log)
            log("· tracefs check: " + (if (allowed) "ok" else "restricted (calibration uses perf)"))
            log("· preflight: " + (if (preflightOk) "tracefs events available" else "tracefs events denied (calibration falls back to perf)"))
            log("! calibration gave no slide: fall back to CVE-2026-98260 base (call_site); inject anyway")
        } else {
            slideHex = own.first
            val pageHex = own.second.ifBlank { "0xffffff7f80000000" }
            log("✓ calibrate: slide=" + slideHex + " page_offset=" + pageHex)
        }

        stage = "注入（CVE-2026-98260 判据）"
        val outcome = withContext(Dispatchers.IO) {
            engine.run(
                Modes.byId("chain_uid0"),
                allowUnmatched = true,
                onStageUpdate = ::log,
                managerPkg = managerPkg,
                safeMode = false,
                slideHex = slideHex,
                pfnBaseHex = own?.second?.ifBlank { null },
                // 本轮已在本方法内跑过 calibrateOwn：不要再让 ExtractEngine 在
                // needsExternalCal 分支里重跑一遍（+7 次往返）。
                skipExternalCal = true,
                onPhase = ::markPhase,
            )
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        if (outcome.detail.isNotBlank()) log(outcome.detail)
        // Only the live module counts. Neither the flow report nor a second su probe is a verdict.
        // settleOnModule 已经统一把 last_ok_boot / last_ok_manager 落盘，这里只补一条日志。
        if (settleOnModule(managerPkg, outcome)) {
            log("✓ /proc/modules 已有 ksud；open manager")
            if (bootId.isNotEmpty()) {
                log("[guard] recorded success for this boot (boot_id=" + bootId.take(8) + ")")
            }
        }
    }
    private fun probeSuDirectly(): Boolean = parseSuUid(
        runCatching {
            val p = ProcessBuilder("/system/bin/sh", "-c", "su -c id 2>/dev/null || /system/bin/su -c id 2>/dev/null")
                .redirectErrorStream(true)
                .start()
            // 没有 su 时 `su -c id` 会一直等授权，必须有上限。
            if (!p.waitFor(800, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                p.destroyForcibly()
                return@runCatching ""
            }
            p.inputStream.bufferedReader().readText()
        }.getOrDefault("")
    )
}
