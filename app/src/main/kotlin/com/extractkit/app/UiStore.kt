package com.extractkit.app

import androidx.compose.animation.core.AnimationSpec
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONObject

/**
 * 9.597 — UI 状态与动效时间线的唯一持有者是 ui-rust。
 * Compose 只读 [UiStore.view]，所有交互走 [UiStore.dispatch]。
 * so 缺失时落到 [LocalUiCore]（与 Rust 同语义、同常量的纯 Kotlin 实现），
 * 行为与动效时间线完全一致，保证 JVM 单测与缺库设备也能跑。
 * 9.600 — 补 toast / 匹配环形 / 结果卡 morph / reduced-motion / 管理器二级页。
 */

// ───────────────────────── 视图模型 ─────────────────────────

internal enum class UiTab(val wire: String) {
    HOME("home"), CALIBRATION("calibration"), FIND("find"), THANKS("thanks");

    companion object {
        fun of(wire: String?): UiTab = values().firstOrNull { it.wire == wire } ?: HOME
    }
}

internal enum class UiSheet(val wire: String) {
    BACKEND("backend"), MANAGER("manager"), LOG("log"), SUPPORT("support"), KERNEL("kernel");

    companion object {
        fun of(wire: String?): UiSheet? = values().firstOrNull { it.wire == wire }
    }
}

internal data class DownloadView(
    val phase: String = "idle",
    val matched: Boolean = false,
    val matching: Boolean = false,
    val started: Boolean = false,
    val done: Long = 0L,
    val total: Long = 1L,
    val speedBps: Double = 0.0,
    val status: String = "",
    val error: String? = null,
    val resultTitle: String? = null,
    val resultDetail: String? = null,
    val resultKernel: String? = null,
    val vanished: Boolean = false,
) {
    val running: Boolean get() = phase == "running"
    val complete: Boolean get() = phase == "complete"

    /** 胶囊仍在树上（退场动画播完后摘掉）。 */
    val visible: Boolean get() = matched && !vanished

    /** 正在播 620ms 退场动画。 */
    val exiting: Boolean get() = phase == "dismissed" && !vanished

    val failed: Boolean get() = error != null
    val percent: Float get() = if (total <= 0L) 0f else (done.toFloat() / total.toFloat() * 100f).coerceIn(0f, 100f)
    /** 速度位：跑完 / 失败后不能还写「连接中…」，那与 100% 并排是逻辑不自洽。 */
    val speedText: String get() = when {
        complete || phase == "dismissed" -> "已完成"
        failed -> "已停止"
        speedBps > 0.0 -> "%.1f MB/s".format(speedBps / 1048576.0)
        else -> "连接中…"
    }
}

internal data class UiView(
    val tab: UiTab = UiTab.HOME,
    val dark: Boolean = false,
    val safeMode: Boolean = true,
    val reducedMotion: Boolean = false,
    val sheet: UiSheet? = null,
    val sheetHeld: UiSheet? = null,
    val managerPage: Int = 0,
    val toast: String = "",
    val toastSeq: Long = 0L,
    val interactionSeq: Long = 0L,
    val download: DownloadView = DownloadView(),
)

// ───────────────────────── 时间线 ─────────────────────────

/** 与 ui-rust 的 TransitionSpec / EASE_* 逐项对应；数值全部抄自网页 ek-mainui.html。 */
internal object UiTiming {
    const val EASE_PAGE = 0
    const val EASE_INDICATOR = 1
    const val EASE_CAPSULE = 2
    const val EASE_LINEAR = 4

    /** 网页 cubic-bezier(.4,0,.2,1)：匹配环。 */
    const val EASE_STANDARD = 5

    /** 网页 cubic-bezier(.34,1.56,.64,1)：下载胶囊出场 / 完成对勾。 */
    const val EASE_POP = 6

    const val PAGE_ENTER_MS = 350
    const val PAGE_EXIT_MS = 180
    const val TAB_INDICATOR_MS = 400
    const val BUTTON_PRESS_MS = 90
    const val BUTTON_RELEASE_MS = 170
    const val BUTTON_ENTER_MS = 560
    const val BUTTON_EXIT_MS = 620
    // 面板与遮罩的动效只保留在 GlassMotion / GlassMainActivity，避免两套时间线漂移。
    const val DOWNLOAD_COMPLETE_HOLD_MS = 1300L
    const val DOWNLOAD_EXIT_MS = 620L

    // ── 9.600：网页逐条抄来 ──
    const val MATCH_RING_MS = 1100
    const val MATCHING_MS = 1250L
    const val RESULT_MORPH_MS = 580
    const val RESULT_MORPH_FADE_MS = 400
    const val DLGO_ENTER_MS = 500
    const val DLGO_ENTER_DELAY_MS = 480
    const val CAPSULE_RESIZE_MS = 500
    const val PROGRESS_BAR_MS = 250
    const val CHECK_POP_MS = 450
    const val TOAST_TRANSFORM_MS = 280
    const val TOAST_FADE_MS = 220
    const val TOAST_HOLD_MS = 1800L
    const val MATCH_TOAST = "已匹配到 PPG-AN00 全量包"

    fun easing(id: Int): Easing = when (id) {
        EASE_INDICATOR -> CubicBezierEasing(0.34f, 1.4f, 0.5f, 1f)
        EASE_CAPSULE -> CubicBezierEasing(0.34f, 1.4f, 0.64f, 1f)
        EASE_LINEAR -> LinearEasing
        EASE_STANDARD -> CubicBezierEasing(0.4f, 0f, 0.2f, 1f)
        EASE_POP -> CubicBezierEasing(0.34f, 1.56f, 0.64f, 1f)
        else -> CubicBezierEasing(0.25f, 0.1f, 0.25f, 1f)
    }

    fun pageEnter(): FiniteAnimationSpec<Float> = tween(PAGE_ENTER_MS, easing = easing(EASE_PAGE))
    fun pageExit(): FiniteAnimationSpec<Float> = tween(PAGE_EXIT_MS, easing = easing(EASE_PAGE))
    fun tabIndicator(): FiniteAnimationSpec<Float> = tween(TAB_INDICATOR_MS, easing = easing(EASE_INDICATOR))
    fun buttonPress(): FiniteAnimationSpec<Float> = tween(BUTTON_PRESS_MS, easing = easing(EASE_PAGE))
    fun buttonRelease(): FiniteAnimationSpec<Float> = tween(BUTTON_RELEASE_MS, easing = easing(EASE_INDICATOR))
    fun capsuleEnter(): FiniteAnimationSpec<Float> = tween(BUTTON_ENTER_MS, easing = easing(EASE_CAPSULE))
    fun capsuleExit(): FiniteAnimationSpec<Float> = tween(BUTTON_EXIT_MS, easing = easing(EASE_CAPSULE))

    /** 下载胶囊退场：轻微回弹的弹性收缩，与 cap / 尺寸 / 槽位共用同一条曲线。 */
    fun <T> capsuleExitSpring(): AnimationSpec<T> = spring(dampingRatio = 0.55f, stiffness = 360f)

    fun matchRing(): FiniteAnimationSpec<Float> = tween(MATCH_RING_MS, easing = easing(EASE_STANDARD))
    fun resultMorph(): FiniteAnimationSpec<Float> = tween(RESULT_MORPH_MS, easing = easing(EASE_CAPSULE))
    fun resultMorphFade(): FiniteAnimationSpec<Float> = tween(RESULT_MORPH_FADE_MS, easing = easing(EASE_PAGE))
    fun dlgoEnter(): FiniteAnimationSpec<Float> = tween(DLGO_ENTER_MS, delayMillis = DLGO_ENTER_DELAY_MS, easing = easing(EASE_POP))
    fun capsuleResize(): FiniteAnimationSpec<Float> = tween(CAPSULE_RESIZE_MS, easing = easing(EASE_CAPSULE))
    fun progressBar(): FiniteAnimationSpec<Float> = tween(PROGRESS_BAR_MS, easing = easing(EASE_LINEAR))
    fun checkPop(): FiniteAnimationSpec<Float> = tween(CHECK_POP_MS, easing = easing(EASE_POP))
    fun toastTransform(): FiniteAnimationSpec<Float> = tween(TOAST_TRANSFORM_MS, easing = easing(EASE_INDICATOR))
    fun toastFade(): FiniteAnimationSpec<Float> = tween(TOAST_FADE_MS, easing = easing(EASE_PAGE))
}

// ───────────────────────── 核心接口 ─────────────────────────

internal class UiResponse(val ok: Boolean, val snapshot: JSONObject?, val error: String?)

internal interface UiCore {
    fun snapshot(): JSONObject
    fun call(method: String, args: JSONObject, nowMs: Long): UiResponse
}

/** 真身：ui-rust 经 JNI。 */
internal object RustUiCore : UiCore {
    override fun snapshot(): JSONObject = runCatching { JSONObject(RustUi.snapshot()) }.getOrElse { JSONObject() }

    override fun call(method: String, args: JSONObject, nowMs: Long): UiResponse {
        val raw = RustUi.call(method, args, nowMs)
        val ok = raw.optBoolean("ok", false)
        val err = if (raw.isNull("error")) null else raw.optString("error", "").ifEmpty { null }
        return UiResponse(ok, raw.optJSONObject("snapshot"), err)
    }
}

/** 兜底：so 缺失 / JVM 单测时与 Rust 同语义的纯 Kotlin 实现。 */
internal class LocalUiCore : UiCore {
    private var state = JSONObject()

    init {
        state.put("tab", "home")
        state.put("dark", false)
        state.put("safe_mode", true)
        state.put("reduced_motion", false)
        state.put("sheet", JSONObject.NULL)
        state.put("sheet_held", JSONObject.NULL)
        state.put("manager_page", 0)
        state.put("download", freshDownload())
        state.put("toast", "")
        state.put("toast_at_ms", JSONObject.NULL)
        state.put("toast_seq", 0L)
        state.put("interaction_seq", 0L)
    }

    private fun freshDownload(): JSONObject {
        val o = JSONObject()
        o.put("phase", "idle")
        o.put("matched", false)
        o.put("matching", false)
        o.put("match_started_at_ms", JSONObject.NULL)
        o.put("started", false)
        o.put("done", 0L)
        o.put("total", 1L)
        o.put("speed_bps", 0.0)
        o.put("status", "")
        o.put("error", JSONObject.NULL)
        o.put("result_title", JSONObject.NULL)
        o.put("result_detail", JSONObject.NULL)
        o.put("result_kernel", JSONObject.NULL)
        o.put("hold_started_at_ms", JSONObject.NULL)
        o.put("dismissed_at_ms", JSONObject.NULL)
        o.put("vanished", false)
        return o
    }

    private fun dl(): JSONObject = state.getJSONObject("download")

    private fun seq() { state.put("interaction_seq", state.optLong("interaction_seq", 0L) + 1L) }

    private fun optStr(o: JSONObject, key: String): String? = if (o.isNull(key)) null else o.optString(key, "").ifEmpty { null }

    private fun showToast(text: String, nowMs: Long): String? {
        if (text.trim().isEmpty()) return "toast text is required"
        seq()
        state.put("toast", text)
        state.put("toast_at_ms", nowMs)
        state.put("toast_seq", state.optLong("toast_seq", 0L) + 1L)
        return null
    }

    override fun snapshot(): JSONObject = runCatching { JSONObject(state.toString()) }.getOrElse { state }

    override fun call(method: String, args: JSONObject, nowMs: Long): UiResponse {
        fun fail(msg: String) = UiResponse(false, null, msg)
        val d = dl()
        val phase = d.optString("phase", "idle")
        when (method) {
            "match_package" -> {
                if (d.optBoolean("matched", false) || d.optBoolean("matching", false)) return fail("package is already matched")
                seq()
                d.put("matched", true)
            }
            "begin_match" -> {
                if (d.optBoolean("matched", false)) return fail("package is already matched")
                if (d.optBoolean("matching", false)) return fail("match is already in flight")
                seq()
                d.put("matching", true)
                d.put("match_started_at_ms", nowMs)
            }
            "begin_download" -> {
                if (phase == "running" || phase == "complete") return fail("download is already in flight")
                if (d.optBoolean("matching", false)) return fail("match is still in flight")
                if (!d.optBoolean("matched", false)) return fail("match a package before downloading")
                seq()
                state.put("download", freshDownload())
                val nd = dl()
                nd.put("matched", true)
                nd.put("started", true)
                nd.put("phase", "running")
            }
            "download_progress" -> {
                if (phase != "running") return fail("download is not running")
                val done = args.optLong("done", -1L)
                val total = args.optLong("total", 0L)
                val speed = args.optDouble("speed_bps", 0.0)
                if (total <= 0L || done < d.optLong("done", 0L) || done > total || speed.isNaN() || speed.isInfinite() || speed < 0.0) {
                    return fail("download progress must be monotonic, bounded and finite")
                }
                d.put("done", done)
                d.put("total", total)
                d.put("speed_bps", speed)
            }
            "download_status" -> {
                if (phase != "running") return fail("download is not running")
                d.put("status", args.optString("status", ""))
            }
            "download_complete" -> {
                if (phase != "running") return fail("download is not running")
                d.put("phase", "complete")
                d.put("done", d.optLong("total", 1L))
                d.put("speed_bps", 0.0)
                d.put("result_title", args.optString("title", ""))
                d.put("result_detail", args.optString("detail", ""))
                d.put("result_kernel", if (args.isNull("kernel")) JSONObject.NULL else args.optString("kernel", ""))
                d.put("hold_started_at_ms", nowMs)
            }
            "download_fail" -> {
                if (phase != "running") return fail("download is not running")
                d.put("phase", "idle")
                d.put("error", args.optString("error", ""))
                d.put("speed_bps", 0.0)
            }
            "dismiss_download" -> {
                if (phase != "complete") return fail("completed download is not visible")
                seq()
                d.put("phase", "dismissed")
                d.put("hold_started_at_ms", JSONObject.NULL)
                d.put("dismissed_at_ms", nowMs)
            }
            "reset_download" -> {
                val retryable = (phase == "idle" && optStr(d, "error") != null) ||
                    (phase == "dismissed" && d.optBoolean("vanished", false))
                if (!retryable) return fail("download is not in a resettable state")
                seq()
                state.put("download", freshDownload())
            }
            "toast" -> {
                showToast(args.optString("text", ""), nowMs)?.let { return fail(it) }
            }
            "manager_page" -> {
                val page = args.optInt("page", -1)
                if (page !in 0..1) return fail("unknown manager page")
                if (state.optInt("manager_page", 0) == page) return fail("manager page is already active")
                seq()
                state.put("manager_page", page)
            }
            "set_reduced_motion" -> {
                state.put("reduced_motion", args.optBoolean("reduced", false))
            }
            "tick" -> {
                if (d.optBoolean("matching", false)) {
                    val at = d.optLong("match_started_at_ms", nowMs)
                    if (nowMs - at >= UiTiming.MATCHING_MS) {
                        d.put("matching", false)
                        d.put("match_started_at_ms", JSONObject.NULL)
                        d.put("matched", true)
                        seq()
                        showToast(UiTiming.MATCH_TOAST, nowMs)
                    }
                }
                if (state.optString("toast", "").isNotEmpty()) {
                    val at = state.optLong("toast_at_ms", nowMs)
                    if (nowMs - at >= UiTiming.TOAST_HOLD_MS) {
                        state.put("toast", "")
                        state.put("toast_at_ms", JSONObject.NULL)
                        seq()
                    }
                }
                val ph = d.optString("phase", "idle")
                if (ph == "complete") {
                    val at = d.optLong("hold_started_at_ms", nowMs)
                    if (nowMs - at >= UiTiming.DOWNLOAD_COMPLETE_HOLD_MS) {
                        seq()
                        d.put("phase", "dismissed")
                        d.put("hold_started_at_ms", JSONObject.NULL)
                        d.put("dismissed_at_ms", nowMs)
                    }
                } else if (ph == "dismissed" && !d.optBoolean("vanished", false)) {
                    val at = d.optLong("dismissed_at_ms", nowMs)
                    if (nowMs - at >= UiTiming.DOWNLOAD_EXIT_MS) {
                        seq()
                        d.put("vanished", true)
                    }
                }
            }
            "tab" -> {
                val target = args.optString("tab", "")
                if (target == state.optString("tab", "home") && state.isNull("sheet")) return fail("target tab is already visible")
                if (!state.isNull("sheet")) return fail("close the active sheet before changing tabs")
                seq()
                state.put("tab", target)
            }
            "sheet_open" -> {
                val target = args.optString("sheet", "")
                if (!state.isNull("sheet") && state.optString("sheet", "") == target) return fail("target sheet is already visible")
                seq()
                state.put("sheet", target)
                state.put("sheet_held", target)
            }
            "sheet_close" -> {
                if (state.isNull("sheet")) return fail("no active sheet to dismiss")
                seq()
                state.put("sheet", JSONObject.NULL)
            }
            "set_dark" -> {
                val v = args.optBoolean("dark", false)
                if (state.optBoolean("dark", false) == v) return fail("theme is already active")
                state.put("dark", v)
            }
            "set_safe_mode" -> {
                val v = args.optBoolean("safe", true)
                if (state.optBoolean("safe_mode", true) == v) return fail("safe mode is already active")
                state.put("safe_mode", v)
            }
            "restore" -> {
                val incoming = runCatching { JSONObject(args.optString("json", "{}")) }.getOrNull()
                    ?: return fail("invalid state json")
                // 先校验再替换：与 Rust UiState::load 一致，失败的 restore 不改任何现有状态。
                val rd = incoming.optJSONObject("download") ?: return fail("invalid download progress")
                val total = rd.optLong("total", 0L)
                val done = rd.optLong("done", 0L)
                if (total <= 0L || done < 0L || done > total) return fail("invalid download progress")
                state = incoming
            }
            else -> return fail("unknown method: " + method)
        }
        return UiResponse(true, snapshot(), null)
    }
}

// ───────────────────────── Store ─────────────────────────

internal object UiStore {
    private val core: UiCore = if (RustUi.available()) RustUiCore else LocalUiCore()

    var view: UiView by mutableStateOf(parse(core.snapshot()))
        private set

    /** true = 正在跑真身 ui-rust；false = 兜底实现。 */
    val native: Boolean get() = RustUi.available()

    private fun parse(o: JSONObject): UiView {
        val d = o.optJSONObject("download") ?: JSONObject()
        return UiView(
            tab = UiTab.of(o.optString("tab", "home")),
            dark = o.optBoolean("dark", false),
            safeMode = o.optBoolean("safe_mode", true),
            reducedMotion = o.optBoolean("reduced_motion", false),
            sheet = if (o.isNull("sheet")) null else UiSheet.of(o.optString("sheet", "")),
            sheetHeld = if (o.isNull("sheet_held")) null else UiSheet.of(o.optString("sheet_held", "")),
            managerPage = o.optInt("manager_page", 0),
            toast = o.optString("toast", ""),
            toastSeq = o.optLong("toast_seq", 0L),
            interactionSeq = o.optLong("interaction_seq", 0L),
            download = DownloadView(
                phase = d.optString("phase", "idle"),
                matched = d.optBoolean("matched", false),
                matching = d.optBoolean("matching", false),
                started = d.optBoolean("started", false),
                done = d.optLong("done", 0L),
                total = d.optLong("total", 1L).coerceAtLeast(1L),
                speedBps = d.optDouble("speed_bps", 0.0),
                status = d.optString("status", ""),
                error = if (d.isNull("error")) null else d.optString("error", "").ifEmpty { null },
                resultTitle = if (d.isNull("result_title")) null else d.optString("result_title", ""),
                resultDetail = if (d.isNull("result_detail")) null else d.optString("result_detail", ""),
                resultKernel = if (d.isNull("result_kernel")) null else d.optString("result_kernel", ""),
                vanished = d.optBoolean("vanished", false),
            ),
        )
    }

    /** 唯一写入口；失败时保留上一帧，不抛异常。 */
    fun dispatch(method: String, args: JSONObject = JSONObject()): Boolean {
        val resp = runCatching { core.call(method, args, System.currentTimeMillis()) }
            .getOrElse { UiResponse(false, null, it.message) }
        val snap = resp.snapshot
        if (resp.ok && snap != null) {
            val next = parse(snap)
            if (next != view) view = next
            return true
        }
        return false
    }

    fun tick(): Boolean = dispatch("tick")

    fun refresh() {
        val next = parse(core.snapshot())
        if (next != view) view = next
    }

    fun restore(json: String) { dispatch("restore", JSONObject().put("json", json)) }

    fun openSheet(sheet: UiSheet) { dispatch("sheet_open", JSONObject().put("sheet", sheet.wire)) }
    fun closeSheet() { dispatch("sheet_close") }
    fun selectTab(tab: UiTab) { dispatch("tab", JSONObject().put("tab", tab.wire)) }
    fun setDark(dark: Boolean) { dispatch("set_dark", JSONObject().put("dark", dark)) }
    fun setSafeMode(safe: Boolean) { dispatch("set_safe_mode", JSONObject().put("safe", safe)) }

    /** 网页 #toast：玻璃弹窗，1800ms 后由 Rust tick 自动收起。 */
    fun toast(text: String) { dispatch("toast", JSONObject().put("text", text)) }

    fun setReducedMotion(reduced: Boolean) { dispatch("set_reduced_motion", JSONObject().put("reduced", reduced)) }

    fun setManagerPage(page: Int) { dispatch("manager_page", JSONObject().put("page", page)) }

    /** 首次点「匹配全量包」：进 1250ms 环形，到点由 tick 收口并自动弹 toast。 */
    fun beginMatch(): Boolean = dispatch("begin_match")

    fun matchPackage(): Boolean = dispatch("match_package")
    fun beginDownload(): Boolean = dispatch("begin_download")
    fun downloadStatus(status: String) { dispatch("download_status", JSONObject().put("status", status)) }

    fun downloadProgress(done: Long, total: Long, speedBps: Double) {
        val a = JSONObject()
        a.put("done", done)
        a.put("total", total)
        a.put("speed_bps", speedBps)
        dispatch("download_progress", a)
    }

    fun downloadComplete(title: String, detail: String, kernel: String?) {
        val a = JSONObject()
        a.put("title", title)
        a.put("detail", detail)
        a.put("kernel", kernel ?: JSONObject.NULL)
        dispatch("download_complete", a)
    }

    fun downloadFail(error: String) { dispatch("download_fail", JSONObject().put("error", error)) }
    fun resetDownload(): Boolean = dispatch("reset_download")
}
