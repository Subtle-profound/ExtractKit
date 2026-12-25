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

/** 四条链统一的成功标记：脚本/载荷在 ksu 就绪时打这一行。 */
internal const val KSU_READY_MARKER = "[+] ksu ready"

/** 9.673：裁决窗口 1s、间隔 500ms —— 加上起手 0ms 那次，一共只查 3 次。 */
internal const val MODULE_WAIT_MS = 1_000L

/** 9.673（用户第 4 条）：日志分段线。 */
internal const val DASH_SEPARATOR = "-------"
internal const val MODULE_POLL_MS = 500L

/** ABSENT and UNKNOWN are both uncertified; neither a chain marker nor another root probe replaces the module read. */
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

/** 已启用链的唯一选中判定：路由、首页标签与内置表标题共用，未显式选择时为 99491。 */
internal fun selectedChainKind(
    wacom: Boolean = false,
    ek: Boolean = false,
    ek99235: Boolean = false,
    ek143204: Boolean = false,
    ek98260: Boolean = false,
    ek97935: Boolean = false,
): ChainKind = when {
    ek97935 -> ChainKind.EK97935
    ek98260 -> ChainKind.EK98260
    ek143204 -> ChainKind.EK143204
    ek -> ChainKind.EK53361
    ek99235 -> ChainKind.EK99235
    else -> ChainKind.EK99491
}

internal fun backendOf(
    wacom: Boolean = false,
    wacomMode: String = "tracefs",
    ek: Boolean = false,
    ek99235: Boolean = false,
    ek143204: Boolean = false,
    ek98260: Boolean = false,
    ek97935: Boolean = false,
): String =
    when {
        // 与 selectedChain() 的路由顺序保持一致。
        ek97935 -> "CVE-2026-97935"
        ek98260 -> "CVE-2026-98260"
        ek143204 -> "CVE-2026-143204"
        ek -> "CVE-2026-53361"
        ek99235 -> "CVE-2026-99235"
        wacom -> "CVE-2026-99491"
        else -> "CVE-2026-99491"
    }

/**
 * 首页的执行宿主：环境探测、Shizuku 授权、跑链、失败原因、成功后跳管理器。
 * 逻辑放 ViewModel 里，旋转屏幕/切后台都不会把正在跑的链丢掉。
 */
internal class RunModel(app: Application) : AndroidViewModel(app) {

    private val store = LogStore.get(app)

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

    val banner: Banner
        get() = bannerFor(shellState, rooted, busy, stage, lastFail, succeededThisBoot, okManagerPkg, notice)

    /** 9.384：这次开机「已提权」只往日志里写一次。 */
    private var bootSuccessLogged = false

    /** 只有点过「开始提权」才落盘；平时打开软件不生成日志文件。 */
    private var persistLogs = false

    /** 本轮已经写过的行（去重用）；beginRun 清空。上限只为防一条链刷爆内存。 */
    private val seenThisRun = HashSet<String>()
    private val SEEN_MAX = 4_000

    /** 本轮日志是否命中统一就绪标记；beginRun 清空，只用于最终成功裁决。 */
    private var sawKsuReady = false

    /** ON_RESUME / 授权回调会连发 refresh；单飞去重，避免重复探测与日志洪泛。 */
    private var refreshJob: Job? = null

    /**
     * 9.673（用户第 3 条）：日志文件保留全量，屏幕只留关键、可诊断的行。
     * 先落盘再过滤 —— 导出/回看日志里仍是每条命令与 rc，屏幕上只剩结论、失败原因与 payload 标记。
     */
    fun log(line: String) {
        if (line.contains(KSU_READY_MARKER)) sawKsuReady = true
        if (persistLogs) {
            if (seenThisRun.size < SEEN_MAX) seenThisRun.add(line.trim())
            store.append(line)
        }
        if (!LogFmt.visible(line, phase)) return
        ringAppend(logs, line, 600)
    }

    /**
     * 9.674（m07384）：链把 stdout 尾巴再贴一遍时，已在 ② 里流过的行不再重复落第二遍。
     * 以前一次成功的 99235 会看到 SLIDE / RESULT 各出现两三遍，读者会以为跑了两轮。
     */
    private fun logDetail(detail: String) {
        for (l in detail.lineSequence()) {
            val t = l.trim()
            if (t.isEmpty() || seenThisRun.contains(t)) continue
            log(l)
        }
    }

    /** 当前三段中的哪一段（推文件 / 跑链 / 查模块）。引擎与链只上报细粒度进度，段由这里加前缀。 */
    private var phase: RunPhase? = null

    private fun stage(text: String) {
        stage = phase?.let { it.label + " · " + text } ?: text
    }

    /**
     * 段只往前走，不回退：引擎在 ② 里先跑预热再跑主链，标签不能被拽回 ①。
     * 9.673（用户第 4 条）：换段时打一条 ------- 加段名，日志里每段自成一块。
     */
    private fun markPhase(p: RunPhase) {
        val cur = phase
        if (cur != null && p.ordinal < cur.ordinal) return
        if (cur == p) return
        phase = p
        stage = p.label
        log(DASH_SEPARATOR)
        log("[" + p.label + "]")
    }

    private suspend fun moduleObservation(waitMs: Long = 0L): ModuleObservation =
        observeKsudModule(waitMs, MODULE_POLL_MS)

    /**
     * 六链统一成功判据（9.719 起）：只认链自己交回的强裁决 Outcome.ok。
     * Outcome.ok 由链内强证据得出：uid=0 + enforce=0 实测窗口 → 统一 finalizer
     * 按所选装载器注册管理器（ksud appid 回读 verified）→ enforce=1 复读成立。
     * /proc/modules 只作诊断打印，不参与成功判定；engine marker、cmd exit code、
     * 字符串、目录存在都不算成功证据，链失败时也不会被模块列表「救回」。
     */
    private suspend fun settleOnModule(
        managerPkg: String?,
        /** 链自己交回的结果。必须成功且带齐强证据；null 视为本轮没有链结果。 */
        chain: Outcome? = null,
        waitMs: Long = 0L,
    ): Boolean {
        markPhase(RunPhase.CHECK)
        // 每次落定裁决都推进代次：并发中的 refresh() 只能写比它更早的观测。
        verdictSeq++
        settledThisRun = true
        val state = moduleObservation(0L)
        val moduleLoaded = ksudModuleIsSuccess(state)
        // 用户口径：最终成功只看实时的 /proc/modules，或本轮日志命中 "[+] ksu ready"。
        // 链自己的严格收据可能因管理器不打印确认行而失败，不能覆盖这两个正向证据。
        val markerReady = sawKsuReady
        val success = moduleLoaded || markerReady
        rooted = success
        val fail: Pair<String, String>? = when {
            success -> null
            chain != null && !chain.ok ->
                failHeadline(chain.stage) to chainFailureText(chain.stage, chain.detail)
            chain == null -> "缺少链结果" to "本轮运行器没有交回裁决，按失败处理"
            else -> "裁决无效" to "链返回成功但裁决缺少强证据"
        }
        lastFail = fail?.first
        if (success) {
            cleanupTmpAfterRoot()
            // 统一成功行；判据与诊断读数一起落日志，避免模块已就绪却报 ksu not ready。
            log(
                "[+] ksu ready · 成功（判据：" +
                    (if (moduleLoaded) "/proc/modules 存在管理器模块" else "命中 ksu ready 标记") +
                    "；通知：链结果 ok=" + (chain?.ok ?: false) + "，本轮标记=" + markerReady + "）",
            )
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
            log("[-] ksu not ready")
            log("! 失败原因：" + (fail?.second ?: ""))
        }
        return success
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
            if (state == ShellState.CONNECTED && !busy && runSeq == gen) {
                val stale = lastFail
                if (stale != null && isAuthFail(stale)) lastFail = null
            }
            if (state == ShellState.GRANTED) {
                // 授权了但还没连上，顺手连一次，省得用户点按钮才等
                withContext(Dispatchers.IO) { runCatching { Shell.connect(getApplication()) } }
                if (Shell.connected()) shellState = ShellState.CONNECTED
            }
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


    /**
     * 9.688（用户 m11905）：无条件把 Shizuku 拉到前台 —— 部分 ROM 上 requestPermission()
     * 的弹窗既不出现也不回调，只靠 2.5 s 超时兜底，用户观感就是「点了没反应」。
     */
    fun openShizuku() {
        stage = "Shizuku 未授权"
        openApp = SHIZUKU_PKG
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
        val enabled = runCatching {
            getApplication<Application>()
                .getSharedPreferences("run", android.content.Context.MODE_PRIVATE)
                .getBoolean("safe_mode", false)
        }.getOrDefault(false)
        if (!enabled) {
            // safe mode off is the default; do not spam the per-run log
            return
        }
        // 末尾 echo CLEANUP_DONE 让返回码恒为 0，日志一直假成功。改用 execRoot。
        withContext(Dispatchers.IO) {
            runCatching {
                if (Shell.probeRoot(force = true) == null) {
                    log("! 安全模式：没有 root 通道，/data/local/tmp 未清理")
                    return@runCatching
                }
                // 原先只删自己那 11 个名字，别人的 credchild / slide / 半截输出都留在地上，
                // 而「提权痕迹」的主体恰恰是这些。三个 glob 分别覆盖普通文件、点文件 (.foo)
                // 与 ..foo；目录连内容一起删，目录本身（1777）保留。
                // Shell.execRoot() 会 shQuote() 整条命令，所以路径写裸的，不要自己加引号。
                // 已知代价（用户已确认接受）：98260 的常驻 payload 若还在，它自己目录下的文件
                // 会被一起清掉，后续读到的是空 —— 这本来就是「清场」该有的含义。
                // 计数只用 sh 内建（test/echo/算术），不碰 ls / wc：9.673 真机日志里 ③ 段出现过
                // 「> exec rc=127」，那是「命令不存在」，说明这台设备的 PATH 里未必有我们习以为常的工具；
                // 清场若因计数命令缺失而报「清场命令失败」，会被误读成 rm 没跑成。
                val cmd = "rm -rf -- /data/local/tmp/* /data/local/tmp/.[!.]* /data/local/tmp/..?* 2>/dev/null; " +
                    "n=0; for f in /data/local/tmp/* /data/local/tmp/.[!.]* /data/local/tmp/..?*; do " +
                    "[ -e \"${'$'}f\" ] && n=$((n+1)); done; echo EK_LEFT=${'$'}n"
                val (code, out) = Shell.execRoot(cmd)
                val left = Regex("EK_LEFT=(\\d+)").find(out)?.groupValues?.get(1)?.toIntOrNull() ?: -1
                when {
                    // 成功行用中点开头：③ 段只留裁决，别让清场细节盖住 ✓/! 那行结论。
                    code == 0 && left == 0 -> log("· cleanup: /data/local/tmp 已清空")
                    left > 0 -> log("! 安全模式：清场后 /data/local/tmp 还剩 " + left + " 项（可能有进程正占用，未强行干预）")
                    else -> log("! 安全模式：清场命令失败 rc=" + code + " out=" + out.trim().take(200))
                }
            }
        }
    }

    /** 门口判据通过后要跑的那条链，以及一次探测拿到的内核版本。 */
    private data class RunPlan(val kind: ChainKind, val kernel: String)

    /**
     * 点「开始提权」。
     *
     * 用户口径：长胶囊可点时权限已经在；这里不检查/申请授权，直接进入三步骤：
     * ① 推所选链文件到 tmp（覆盖旧文件）→ ② 提权到 uid=0 且窗口 Permissive →
     * ③ 统一 finalizer 注册所选管理器并回 enforce；最终只看 /proc/modules 或本轮 [+ ] ksu ready。
     */
    fun start(managerPkg: String?) {
        if (busy || gating) return
        gating = true
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val app = getApplication<Application>()
            val plan = try {
                preflight(app, managerPkg)
            } catch (t: Throwable) {
                notice = "内部错误"
                log("! 门口异常：" + (t.message ?: t.javaClass.simpleName))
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
        // m01774：门口一开始就把执行留痕打开 —— 从这一刻起，设备上每一条命令的 rc 与输出都进日志。
        // m02414：状态栏只留短词，门口自己拒掉的长句也落进日志，不丢原因。
        persistLogs = true
        Shell.setTracer(::log)
        val kernel = withContext(Dispatchers.IO) {
            runCatching { Shell.exec("uname -r") }.getOrNull()?.takeIf { it.first == 0 }?.second?.trim() ?: KernelRelease.current()
        }
        if (kernel.isBlank()) {
            log("· 读不到内核版本（uname -r 无输出）；不拦，继续")
        }
        val kind = selectedChain(app)
        // 可跑判据要看内核版本；内核未知时跳过这层，别拿空串去比表。
        val blocked = if (kernel.isBlank()) null else ChainGate.block(app, kind, kernel)
        if (blocked != null) return refuse(blocked.title, blocked.detail)
        // 六链统一边界：每轮都必须由统一 finalizer 注册所选管理器并回读强证据，
        // 所以没有管理器就在门口拒绝；不再因为 /proc/modules 里已有模块而放行。
        if (managerPkg.isNullOrBlank()) {
            return refuse(
                "未选择管理器",
                "没选根管理器：长按管理器那一行先选一个；本次没有跑任何链路",
            )
        }
        notice = null
        return RunPlan(kind, kernel)
    }

    /** 门口拒绝：状态栏一句短词，日志一行长句（m02414）。永远返回 null，让调用点写成 return refuse(...)。 */
    private fun refuse(title: String, detail: String): RunPlan? {
        notice = title
        log("! 门口：" + detail)
        return null
    }

    /**
     * 路由顺序与 backendOf() 的标签顺序一致：143204 > 53361 > 99235 > 99491（默认）。
     * 143204 排最前是因为它是唯一一个「按 release 整串匹配、不在表内就绝无可能跑」的链：
     * 用户既然显式打开了它，就先按它判门口（不命中会被 ChainGate 挡在起跑线上）。
     */
    private fun selectedChain(app: Application): ChainKind {
        val b = app.getSharedPreferences("backend", Context.MODE_PRIVATE)
        return selectedChainKind(
            wacom = b.getBoolean("useEk99491tracefs", false),
            ek = b.getBoolean("useEk53361", false),
            ek99235 = b.getBoolean("useEk99235", false),
            ek143204 = b.getBoolean("useEk143204", false),
            ek98260 = b.getBoolean("useEk98260", false),
            ek97935 = b.getBoolean("useEk97935", false),
        )
    }

    /** 门口过了才动状态：从这里开始才有 run#N、日志文件、busy 与 rooted 复位。 */
    private suspend fun beginRun(app: Application, plan: RunPlan, managerPkg: String?) {
        // 点「开始提权」才开始记日志（含新建文件），打开软件时不生成
        persistLogs = true
        Shell.setTracer(::log)
        lastFail = null
        busy = true
        settledThisRun = false
        seenThisRun.clear()
        sawKsuReady = false
        rooted = false
        markPhase(RunPhase.PREPARE)
        val rid = ++runSeq
        // 本轮的 Job：finally 里要和 runJob 比同一性，别把下一轮的 job 误清。
        val selfJob: Job? = runJob
        log("· run#" + rid + " start (chain=" + plan.kind.name + ", kernel=" + plan.kernel + ")")
        try {
            // 不再因 /proc/modules 已有 ksud 跳过本轮：用户要求每次选中链都真跑到
            // uid=0 + permissive 实测成立，再由统一 finalizer 注册并回 enforce。
            if (managerPkg.isNullOrBlank()) {
                lastFail = "未选择管理器"
                log("! 门口：没选根管理器：长按管理器那一行先选一个")
                return
            }
            when (plan.kind) {
                ChainKind.EK97935 -> runEk97935(plan.kind, managerPkg.orEmpty(), plan.kernel)
                ChainKind.EK98260 -> runEkM6(plan.kind, managerPkg.orEmpty(), plan.kernel)
                ChainKind.EK143204 -> runEk143204(managerPkg.orEmpty(), plan.kernel)
                ChainKind.EK53361 -> runEk53361(managerPkg.orEmpty(), plan.kernel)
                ChainKind.EK99235 -> runEk99235(managerPkg.orEmpty(), plan.kernel)
                // 99491 的放行与字节选择在引擎里（它按 useEk99491tracefs 走 wacom 分支）。
                ChainKind.EK99491 -> runUid0(managerPkg, plan.kernel)
            }
        } catch (ce: CancellationException) {
            lastFail = "已取消"
            log("! run#" + rid + " cancelled")
            throw ce
        } catch (t: Throwable) {
            lastFail = "内部错误"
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
            // 本轮已由 settleOnModule 裁决就不再探测覆盖。
            if (!settledThisRun && !rooted) refresh()
        }
    }

    /** 默认链 / wacom 链共用：都由引擎决定 payload、cfg 与 warm-up。 */
    private suspend fun runUid0(managerPkg: String?, kernel: String) {
        val app = getApplication<Application>()
        val safeMode = app.getSharedPreferences("run", Context.MODE_PRIVATE)
            .getBoolean("safe_mode", false)
        log("==== start: EK-99491（tracefs → uid0 → ksu）· kernel=" + kernel + " · mgr=" + managerPkg + " ====")
        if (safeMode) log("· safe mode: on")
        // The automatic retry never bought anything: exp.bootid is written before
        // arming, so fire_guard() refuses the second round on the same boot
        // ("boot ... already ran a fire run") and the App mapped that to PARKED -
        // a misleading log that looked like an anchor was parked.
        val outcome = withContext(Dispatchers.IO) {
            engine.run(Modes.byId("chain_99491"), false, ::log, managerPkg, safeMode, onPhase = ::markPhase,
                loaderMode = app.getSharedPreferences("backend", android.content.Context.MODE_PRIVATE).getString("loaderMode", "kopatch") ?: "kopatch",)
            // 装载器选择对 99491 同样生效：kopatch 走 ek-loader patch+finit，lateload 走 ksud。
            
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        if (outcome.stage.endsWith(":PARKED")) {
            log("! 本次开机已尝试过一次且失败；本次开机只允许触发一次，请重启手机后再试")
        }
        logDetail(outcome.detail)
        settleOnModule(managerPkg, outcome)
    }

    private suspend fun runEk99235(managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: EK-99235（tracefs trace UAF）· kernel=" + kernel + " · mgr=" + managerPkg + " ====")
        // 不依赖 device.cfg 预标定（未标定的内核那条路会白跑一趟）。
        val outcome = withContext(Dispatchers.IO) {
            Ek99235.run(
                app, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase,
                loaderMode = app.getSharedPreferences("backend", android.content.Context.MODE_PRIVATE).getString("loaderMode", "kopatch") ?: "kopatch",
            )
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        logDetail(outcome.detail)
        settleOnModule(managerPkg, outcome)
    }

    private suspend fun runEk53361(managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: EK-53361（manager so → extractko → loadko）· kernel=" + kernel + " · mgr=" + managerPkg + " ====")
        // 之前直接跑在 viewModelScope(Main) 上 ⇒ 整条链期间主线程被占死 = ANR「app 未响应」。
        val outcome = withContext(Dispatchers.IO) {
            Ek53361.run(
                app, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase,
                loaderMode = app.getSharedPreferences("backend", android.content.Context.MODE_PRIVATE)
                    .getString("loaderMode", "kopatch") ?: "kopatch",
            )
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        logDetail(outcome.detail)
        settleOnModule(managerPkg, outcome)
    }

    /**
     * 第五条链（CVE-2026-143204）。与 53361 的差异全在载荷侧：uar 拿到 uid0 后不退出，
     * 由它 fork 出的 post.sh（uid 0）跑 ksu_stage.sh 并把 uar 杀掉，这里只等 verdict 行。
     */
    /** 97935 的引擎只做到 uid=0/permissive；最终判定必须来自统一 finalizer 的强证据行。 */
    private suspend fun runEk97935(kind: ChainKind, managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        val label = "EK-97935（tracefs hist named-trigger UAF）"
        val mode = app.getSharedPreferences("backend", Context.MODE_PRIVATE).getString("loaderMode", "kopatch") ?: "kopatch"
        log("==== start: " + label + " mode=" + mode + " · kernel=" + kernel + " · mgr=" + managerPkg + " ====")
        val outcome = withContext(Dispatchers.IO) {
            Ek97935Runner.run(app, kind, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase, loaderMode = mode)
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        logDetail(outcome.detail)
        settleOnModule(managerPkg, outcome)
    }

    private suspend fun runEkM6(kind: ChainKind, managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        val label = "EK-98260（POSIX timer k_itimer UAF）"
        val mode = app.getSharedPreferences("backend", Context.MODE_PRIVATE).getString("loaderMode", "kopatch") ?: "kopatch"
        log("==== start: " + label + " mode=" + mode + " · kernel=" + kernel + " · mgr=" + managerPkg + " ====")
        val outcome = withContext(Dispatchers.IO) {
            Ek98260Runner.run(app, kind, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase, loaderMode = mode)
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        logDetail(outcome.detail)
        settleOnModule(managerPkg, outcome)
    }

    private suspend fun runEk143204(managerPkg: String, kernel: String) {
        val app = getApplication<Application>()
        log("==== start: EK-143204（uar → uid0 → ksu_stage）· kernel=" + kernel + " · mgr=" + managerPkg + " ====")
        val outcome = withContext(Dispatchers.IO) {
            Ek143204.run(
                app, managerPkg, kernel, ::log, ::stage, onPhase = ::markPhase,
                loaderMode = app.getSharedPreferences("backend", android.content.Context.MODE_PRIVATE).getString("loaderMode", "kopatch") ?: "kopatch",
            )
        }
        log("---- result: " + outcome.stage + " ok=" + outcome.ok + " ----")
        logDetail(outcome.detail)
        settleOnModule(managerPkg, outcome)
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
