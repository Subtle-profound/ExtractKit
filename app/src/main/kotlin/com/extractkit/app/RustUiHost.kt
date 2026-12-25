package com.extractkit.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.input.pointer.changedToUpIgnoreConsumed
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/* Rust-drawn UI host: the whole scene (layout, paint list, motion, hit-testing) lives in ui-rust/src/scene.rs.
 * Kotlin only owns the android.graphics.Canvas rasterizer, pointer injection and system side effects. */

internal const val PREFS_BACKEND = "backend"
internal const val PREF_LOADER = "loaderMode"
internal const val PREF_MANAGER = "manager"

internal class SceneBridge {
    var w = 360f
    var h = 780f
    val queue = java.util.ArrayDeque<JSONObject>()
    var bootStart = 0L
}

internal class SceneActions(
    val activity: GlassMainActivity,
    val model: RunModel,
    val calib: CalibrationModel,
    val pickBoot: () -> Unit,
    val pickProfile: () -> Unit,
    val exportDiag: () -> Unit,
    val setApps: (List<AppEntry>) -> Unit,
    val scope: kotlinx.coroutines.CoroutineScope,
) {
    val ctx: Context get() = activity.applicationContext
    val backendPrefs get() = ctx.getSharedPreferences(PREFS_BACKEND, Context.MODE_PRIVATE)

    fun flags(): BooleanArray {
        val p = backendPrefs
        return booleanArrayOf(p.getBoolean("useEk53361", false), p.getBoolean("useEk99235", false), p.getBoolean("useEk143204", false), p.getBoolean("useEk98260", false), p.getBoolean("useEk97935", false), p.getBoolean("useEk99491tracefs", false))
    }

    fun selectedKind(): ChainKind {
        val f = flags() // 53361, 99235, 143204, 98260, 97935, 99491
        return selectedChainKind(wacom = f[5], ek = f[0], ek99235 = f[1], ek143204 = f[2], ek98260 = f[3], ek97935 = f[4])
    }

    fun managerChoice(): ManagerChoice {
        val ov = activity.managerOverride()
        val installed = activity.installedPkgs()
        val order = MANAGERS.keys.toList()
        return if (selectedKind() == ChainKind.EK98260) ManagerChooser.forEk53361(installed, order, MANAGERS, ov)
        else ManagerChooser.choose(ov, installed, order, MANAGERS)
    }

    fun pickChain(kind: ChainKind) {
        backendPrefs.edit()
            .putBoolean("useEk99491tracefs", kind == ChainKind.EK99491)
            .putString("wacomMode", "tracefs")
            .putBoolean("useEk53361", kind == ChainKind.EK53361)
            .putBoolean("useEk99235", kind == ChainKind.EK99235)
            .putBoolean("useEk143204", kind == ChainKind.EK143204)
            .putBoolean("useEk98260", kind == ChainKind.EK98260)
            .putBoolean("useEk97935", kind == ChainKind.EK97935)
            .apply()
        UiStore.closeSheet()
    }

    fun run() {
        if (model.busy) return
        model.start(managerChoice().pkg)
    }

    fun fullOta() {
        when {
            FullOtaRunner.running -> FullOtaRunner.cancel()
            FullOtaRunner.complete -> FullOtaRunner.dismissResult()
            else -> FullOtaRunner.start(ctx)
        }
    }

    fun bootImage() {
        val d = UiStore.view.download
        if (d.failed) {
            UiStore.resetDownload()
            UiStore.matchPackage()
            UiStore.beginDownload()
            DownloadRunner.start(ctx)
        } else if (!d.started) {
            UiStore.beginDownload()
            DownloadRunner.start(ctx)
        }
    }

    fun diagnosticText(): String {
        val logs = model.logs.takeLast(20).joinToString("\n")
        return buildString {
            appendLine("ExtractKit " + BuildConfig.VERSION_NAME)
            appendLine("device=" + android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL)
            appendLine("android=" + android.os.Build.VERSION.RELEASE + " sdk=" + android.os.Build.VERSION.SDK_INT)
            appendLine("kernel=" + System.getProperty("os.version"))
            appendLine("chain=" + chainDisplayName(selectedKind()))
            appendLine("loader=" + backendPrefs.getString(PREF_LOADER, "kopatch"))
            appendLine("--- recent log ---")
            append(logs)
        }
    }

    fun onTap(id: String) {
        when {
            id == "theme" -> { EkTheme.toggle(activity); UiStore.setDark(EkTheme.dark) }
            id == "run" -> run()
            id == "safe_mode" -> UiStore.setSafeMode(!UiStore.view.safeMode)
            id == "banner" -> when (model.banner.action) {
                BannerAction.SHOW_LOG -> UiStore.openSheet(UiSheet.LOG)
                BannerAction.OPEN_MANAGER -> { val p = managerChoice().pkg; val i = if (p != null) ctx.packageManager.getLaunchIntentForPackage(p) else null; if (i != null) activity.startActivity(i) else UiStore.openSheet(UiSheet.MANAGER) }
                BannerAction.REQUEST_PERM -> model.requestPermission()
                BannerAction.INSTALL_SHIZUKU -> model.openShizuku()
                else -> Unit
            }
            id.startsWith("sheet:") -> UiSheet.values().firstOrNull { it.wire == id.removePrefix("sheet:") || it.name.equals(id.removePrefix("sheet:"), true) }?.let { UiStore.openSheet(it) }
            id == "c_pick" -> pickBoot()
            id == "c_import" -> pickProfile()
            id == "c_save" -> calib.saveProfile()
            id == "c_share" -> calib.shareProfile()
            id.startsWith("chain:") -> {
                val nm = id.removePrefix("chain:")
                val kind = when (nm) { "EK53361" -> ChainKind.EK53361; "EK99235" -> ChainKind.EK99235; "EK143204" -> ChainKind.EK143204; "EK98260" -> ChainKind.EK98260; "EK97935" -> ChainKind.EK97935; else -> ChainKind.EK99491 }
                pickChain(kind)
            }
            id.startsWith("loader:") -> { backendPrefs.edit().putString(PREF_LOADER, id.removePrefix("loader:")).apply(); UiStore.closeSheet() }
            id.startsWith("manager_pick:") -> {
                val pkg = id.removePrefix("manager_pick:")
                val e = activity.getSharedPreferences(PREF_MANAGER, Context.MODE_PRIVATE).edit()
                if (pkg.isBlank()) e.remove("pkg").remove("manual").apply() else e.putString("pkg", pkg).putBoolean("manual", true).apply()
                UiStore.setManagerPage(0); UiStore.closeSheet()
            }
            id == "manager_page:apps" -> { UiStore.setManagerPage(1); scope.launch { loadApps() } }
            id == "manager:back" || id == "manager_page:home" || id == "close_sheet" || id == "backdrop" -> { if (UiStore.view.managerPage == 1) UiStore.setManagerPage(0) else UiStore.closeSheet() }
            id == "f_full" -> fullOta()
            id == "f_boot" -> bootImage()
            id == "diagnostic_copy" -> { val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager; cm.setPrimaryClip(ClipData.newPlainText("ExtractKit", diagnosticText())) }
            id == "diagnostic_export" -> exportDiag()
            id == "find_refresh" || id == "f_refresh" -> UiStore.refresh()
            id == "f_match" -> UiStore.matchPackage()
            else -> Unit
        }
    }

    suspend fun loadApps() {
        val list = withContext(Dispatchers.IO) { runCatching { loadAppEntries(ctx, 0, null).map { it.first } }.getOrDefault(emptyList()) }
        setApps(list)
        UiStore.setManagerPage(1)
    }
}

internal fun handleSceneCommands(out: JSONObject, a: SceneActions) {
    val cmds = out.optJSONArray("commands") ?: return
    for (i in 0 until cmds.length()) {
        val c = cmds.optJSONObject(i) ?: continue
        when (c.optString("type")) {
            "select_tab" -> UiStore.selectTab(when (c.optString("id")) { "calibration" -> UiTab.CALIBRATION; "find" -> UiTab.FIND; "thanks" -> UiTab.THANKS; else -> UiTab.HOME })
            "open_sheet" -> UiSheet.values().firstOrNull { it.wire == c.optString("id") || it.name.equals(c.optString("id"), true) }?.let { UiStore.openSheet(it) }
            "close_sheet" -> if (UiStore.view.managerPage == 1) UiStore.setManagerPage(0) else UiStore.closeSheet()
            "tap" -> a.onTap(c.optString("id"))
        }
    }
}

@Composable
internal fun RustAppRoot(activity: GlassMainActivity, model: RunModel) {
    val calib: CalibrationModel = viewModel { CalibrationModel(activity.application) }
    val ctx = activity.applicationContext
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current.density
    val reduced = LocalGlassReducedMotion.current
    val dark = EkTheme.dark
    val view = UiStore.view

    var apps by remember { mutableStateOf<List<AppEntry>>(emptyList()) }
    var installed by remember { mutableStateOf(activity.installedPkgs()) }
    var full by remember { mutableStateOf(FullOtaRunner.running to FullOtaRunner.complete) }
    var frame by remember { mutableLongStateOf(0L) }
    val bridge = remember { SceneBridge() }

    val pickBoot = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) calib.analyze(activity.contentResolver, uri) }
    val pickProfile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) calib.importProfile(activity.contentResolver, uri) }
    var exportRef: (() -> Unit)? = null
    val actions = SceneActions(activity, model, calib, { pickBoot.launch(arrayOf("*/*")) }, { pickProfile.launch(arrayOf("*/*")) }, { exportRef?.invoke() }, { apps = it }, scope)
    val exportDoc = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri -> if (uri != null) scope.launch(Dispatchers.IO) { runCatching { activity.contentResolver.openOutputStream(uri)?.use { it.write(actions.diagnosticText().toByteArray()) } } } }
    LaunchedEffect(Unit) { exportRef = { runCatching { exportDoc.launch("ExtractKit-" + BuildConfig.VERSION_NAME + ".txt") } } }

    LaunchedEffect(Unit) {
        model.refresh()
        while (isActive) {
            UiStore.tick()
            val running = FullOtaRunner.running
            val complete = FullOtaRunner.complete
            if (full.first != running || full.second != complete) full = running to complete
            delay(50)
        }
    }
    LaunchedEffect(Unit) { while (isActive) { model.refresh(); installed = activity.installedPkgs(); UiStore.matchPackage(); delay(3500) } }
    LaunchedEffect(calib.shareIntent) { calib.shareIntent?.let { runCatching { activity.startActivity(it) }; calib.shareIntent = null } }
    LaunchedEffect(model.busy) { if (model.busy) UiStore.openSheet(UiSheet.LOG) }
    LaunchedEffect(view.managerPage) { if (view.managerPage == 1 && apps.isEmpty()) actions.loadApps() }

    BackHandler(enabled = view.sheet != null || view.managerPage != 0) {
        if (view.managerPage != 0) UiStore.setManagerPage(0) else UiStore.closeSheet()
    }

    Canvas(
        modifier = Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)
            .pointerInput(Unit) {
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    bridge.queue.add(JSONObject().put("event", "down").put("x", down.position.x / density).put("y", down.position.y / density).put("lid", down.id.value))
                    var last = down.position
                    var active = true
                    while (active) {
                        val ev = awaitPointerEvent()
                        for (ch in ev.changes) {
                            if (ch.changedToUpIgnoreConsumed() || !ch.pressed) {
                                bridge.queue.add(JSONObject().put("event", "up").put("x", ch.position.x / density).put("y", ch.position.y / density).put("lid", ch.id.value))
                                active = false
                            } else if ((ch.position - last).getDistance() > 0.5f) {
                                val dy = (last.y - ch.position.y) / density
                                bridge.queue.add(JSONObject().put("event", "move").put("x", ch.position.x / density).put("y", ch.position.y / density).put("dy", dy).put("lid", ch.id.value))
                                last = ch.position
                                ch.consume()
                            }
                        }
                    }
                }
            }
    ) {
        val tick = frame
        bridge.w = size.width / density
        bridge.h = size.height / density
        val now = tick / 1_000_000L
        val data = sceneData(activity, model, calib, actions, installed, apps)
        val req = JSONObject().put("event", "frame").put("t", now).put("now", now).put("w", bridge.w.toDouble()).put("h", bridge.h.toDouble()).put("data", data)
        var out = runCatching { JSONObject(RustUi.call("scene", req, now).toString()) }.getOrNull()
        var guard = 0
        while (bridge.queue.isNotEmpty() && guard < 6) {
            val e = bridge.queue.poll()
            val r = JSONObject().put("event", e.optString("event")).put("t", now).put("now", now).put("w", bridge.w.toDouble()).put("h", bridge.h.toDouble())
            if (e.has("x")) r.put("x", e.optDouble("x"))
            if (e.has("y")) r.put("y", e.optDouble("y"))
            if (e.has("dy")) r.put("dy", e.optDouble("dy"))
            r.put("data", data)
            val res = runCatching { JSONObject(RustUi.call("scene", r, now).toString()) }.getOrNull()
            if (res != null) { out = res; val copy = res; scope.launch { runCatching { handleSceneCommands(copy, actions) } } }
            guard++
        }
        if (out != null) drawRustScene(out, dark)
    }
    LaunchedEffect(Unit) { while (isActive) { withFrameNanos { frame = it } } }
}

internal fun sceneData(activity: GlassMainActivity, model: RunModel, calib: CalibrationModel, a: SceneActions, installed: Set<String>, apps: List<AppEntry>): JSONObject {
    val v = UiStore.view
    val d = v.download
    val chain = a.selectedKind()
    val choice = a.managerChoice()
    val kernel = calib.kernel.takeIf { it != "未解析" && it.isNotBlank() } ?: KernelRelease.current()
    val match = runCatching { OtaKernelIndex.match(activity, kernel) }.getOrNull()
    val loader = a.backendPrefs.getString(PREF_LOADER, "kopatch") ?: "kopatch"
    val logs = model.logs.filter { LogFmt.visible(it) }
    val o = JSONObject()
    o.put("tab", v.tab.wire)
    o.put("sheet", v.sheet?.wire ?: "")
    o.put("version", BuildConfig.VERSION_NAME)
    o.put("version_text", "ExtractKit v" + BuildConfig.VERSION_NAME)
    o.put("kernel", kernel)
    o.put("kernel_short", kernel.take(24))
    o.put("chain_kind", chainDisplayName(chain))
    o.put("chain_label", chainDisplayName(chain))
    o.put("stage_label", model.stage.ifBlank { "待命" })
    o.put("record_status", if (model.rooted) "已 Root" else "未 Root")
    o.put("manager_label", choice.label)
    o.put("manager_package", choice.pkg ?: choice.label)
    o.put("manager_page", if (v.managerPage == 1) "apps" else "root")
    o.put("loader_mode", loader)
    o.put("loader_label", when (loader) { "lateload" -> "late-load"; "kopatch" -> "kopatch"; else -> loader })
    o.put("ready", model.rooted)
    o.put("root_title", if (model.rooted) "Root 已就绪" else "尚未取得 Root")
    o.put("root_detail", model.banner.sub.ifBlank { "选择执行链路后点击开始提权" })
    o.put("banner_title", model.banner.title)
    o.put("banner_sub", model.banner.sub)
    o.put("banner_action_text", when (model.banner.action) { BannerAction.SHOW_LOG -> "查看日志"; BannerAction.OPEN_MANAGER -> "打开管理器"; BannerAction.REQUEST_PERM -> "授予权限"; BannerAction.INSTALL_SHIZUKU -> "安装 Shizuku"; else -> "" })
    val lastLog = logs.lastOrNull() ?: ""
    o.put("last_result_title", when { model.busy -> "正在执行"; model.lastFail != null -> "上次未完成"; logs.isNotEmpty() -> "最近记录"; else -> "暂无记录" })
    o.put("last_result_detail", model.lastFail ?: lastLog.ifBlank { "点击开始提权，自动推到所选链路并执行" })
    o.put("safe_mode", if (v.safeMode) 1 else 0)
    o.put("dark", if (EkTheme.dark) 1 else 0)
    o.put("reduced", if (v.reducedMotion) 1 else 0)
    o.put("full_ota", if (FullOtaRunner.running || FullOtaRunner.complete || FullOtaRunner.error != null) 1 else 0)
    o.put("boot_img", if (d.running || d.complete || d.exiting || d.failed) 1 else 0)
    o.put("f_matched", if (match != null) 1 else 0)
    o.put("f_matching", if (d.matching) 1 else 0)
    o.put("f_version", match?.version ?: "—")
    o.put("f_model", match?.modelCode ?: "—")
    o.put("f_id", match?.versionId?.toString() ?: "—")
    o.put("f_patch", match?.patch ?: "—")
    o.put("f_size", match?.sizeGb ?: "—")
    o.put("f_full_active", if (FullOtaRunner.running || FullOtaRunner.complete || FullOtaRunner.error != null || (d.running && d.matched)) 1 else 0)
    o.put("f_boot_active", if (d.running || d.complete || d.exiting || d.failed) 1 else 0)
    o.put("c_kernel", calib.kernel)
    o.put("c_syms", calib.symsLabel)
    o.put("c_btf", calib.btfLabel)
    o.put("c_ready", if (calib.ready) 1 else 0)
    o.put("c_busy", if (calib.busy) 1 else 0)
    o.put("c_can_save", if (calib.canSave) 1 else 0)
    o.put("c_sig_enforce", when (calib.sigEnforce) { true -> 1; false -> 0; null -> -1 })
    o.put("c_log", calib.logLines.takeLast(14).joinToString("\n"))
    o.put("c_message", calib.message ?: "")
    val rows = JSONArray()
    for (r in calib.chainRows) rows.put(JSONArray().put(r.first).put(r.second))
    o.put("c_rows", rows)
    val kernels = JSONArray()
    kernels.put(JSONObject().put("title", kernel).put("detail", chainDisplayName(chain) + " · 当前运行内核").put("group", "当前"))
    kernels.put(JSONObject().put("title", "手动标定").put("detail", "标定页解析 boot 镜像后可现场生成 EK-98260 profile").put("group", "适配"))
    o.put("kernels", kernels)
    o.put("k_title", chainDisplayName(chain) + " · 内置内核表")
    o.put("k_group", "当前")
    o.put("log_text", logs.takeLast(120).joinToString("\n").ifBlank { "暂无日志" })
    o.put("log_file", "")
    val appsArr = JSONArray()
    for (e in apps) appsArr.put(JSONObject().put("pkg", e.pkg).put("label", e.label).put("manager", if (e.isManager) 1 else 0))
    o.put("apps", appsArr)
    o.put("app_count", apps.size)
    val mgrs = JSONArray()
    for ((pkg, label) in MANAGERS) mgrs.put(JSONObject().put("pkg", pkg).put("label", label))
    o.put("managers", mgrs)
    val inst = JSONArray()
    for ((pkg, label) in MANAGERS) if (installed.contains(pkg)) inst.put(JSONObject().put("pkg", pkg).put("label", label))
    o.put("installed", inst)
    val fo = JSONObject().put("active", FullOtaRunner.running || FullOtaRunner.complete).put("running", FullOtaRunner.running).put("complete", FullOtaRunner.complete).put("error", FullOtaRunner.error ?: "").put("status", FullOtaRunner.status).put("progress", FullOtaRunner.percent).put("title", if (FullOtaRunner.complete) "全量包已下载" else "下载全量包").put("detail", FullOtaRunner.error ?: (FullOtaRunner.resultName ?: "荣耀全量包 · " + (match?.version ?: "当前机型")))
    o.put("full_ota_state", fo)
    val bi = JSONObject().put("active", d.started || d.failed || d.complete).put("running", d.running).put("complete", d.complete).put("error", d.error ?: "").put("status", d.status).put("progress", d.percent).put("title", if (d.complete) "boot 镜像已下载" else "下载 boot.img").put("detail", d.error ?: (d.resultTitle ?: (match?.version ?: "匹配当前内核版本")))
    o.put("boot_img_state", bi)
    o.put("download_running", d.running || FullOtaRunner.running)
    return o
}

private fun parseColor(s: String, fallback: Int): Int {
    if (s.isBlank()) return fallback
    return try {
        val h = s.removePrefix("#");
        if (h.length == 8) h.toLong(16).toInt() else if (h.length == 6) (0xFF000000L or h.toLong(16)).toInt() else fallback
    } catch (e: Exception) { fallback }
}

internal fun DrawScope.drawRustScene(out: JSONObject, dark: Boolean) {
    val w = size.width
    val h = size.height
    val wDp = out.optDouble("w", 360.0).toFloat()
    val hDp = out.optDouble("h", 780.0).toFloat()
    val s = w / wDp
    drawIntoCanvas { canvas ->
        val nc = canvas.nativeCanvas
        nc.save()
        val bg = android.graphics.LinearGradient(0f, 0f, 0f, h,
            if (dark) intArrayOf(0xFF080B11.toInt(), 0xFF0E1520.toInt(), 0xFF0A121B.toInt()) else intArrayOf(0xFFF4F6FB.toInt(), 0xFFE9EEF6.toInt(), 0xFFE3EAF4.toInt()),
            floatArrayOf(0f, 0.55f, 1f), android.graphics.Shader.TileMode.CLAMP)
        val bgPaint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { shader = bg }
        nc.drawRect(0f, 0f, w, h, bgPaint)
        val glow = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { color = if (dark) 0x1810B4FF else 0x144C7DFF }
        nc.drawCircle(w * 0.86f, h * 0.08f, w * 0.42f, glow)
        nc.drawCircle(w * 0.08f, h * 0.72f, w * 0.46f, glow)
        nc.scale(s, s)
        val nodes = out.optJSONArray("nodes") ?: JSONArray()
        val fill = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { style = android.graphics.Paint.Style.FILL }
        val stroke = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { style = android.graphics.Paint.Style.STROKE; strokeCap = android.graphics.Paint.Cap.ROUND }
        val tp = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { isSubpixelText = true }
        val normal = android.graphics.Typeface.create("sans-serif", android.graphics.Typeface.NORMAL)
        val bold = android.graphics.Typeface.create("sans-serif", android.graphics.Typeface.BOLD)
        for (i in 0 until nodes.length()) {
            val n = nodes.optJSONObject(i) ?: continue
            val a = n.optDouble("a", 1.0).toFloat().coerceIn(0f, 1f)
            if (a <= 0.001f) continue
            var clipped = false
            if (n.has("ct") && n.has("cb")) {
                val ct = n.optDouble("ct").toFloat(); val cb = n.optDouble("cb").toFloat()
                if (cb > ct) { nc.save(); nc.clipRect(-wDp, ct, wDp * 2f, cb); clipped = true }
            }
            when (n.optString("t")) {
                "rect", "sheet" -> {
                    val x = n.optDouble("x").toFloat(); val y = n.optDouble("y").toFloat(); val rw = n.optDouble("w").toFloat(); val rh = n.optDouble("h").toFloat(); val r = n.optDouble("r").toFloat()
                    if (n.optString("t") == "sheet") {
                        val shadowCol = if (dark) 0x66000000 else 0x3A0A2040
                        fill.color = shadowCol; fill.alpha = (fill.alpha * a * 0.55f).toInt()
                        nc.drawRoundRect(x - 6f, y + 10f, x + rw + 6f, y + rh + 16f, r + 8f, r + 8f, fill)
                        fill.color = if (dark) 0xF2161E2A.toInt() else 0xF7FFFFFF.toInt(); fill.alpha = (0xF2 * a).toInt()
                        nc.drawRoundRect(x, y, x + rw, y + rh, r, r, fill)
                        stroke.color = if (dark) 0x33FFFFFF else 0x33406090; stroke.strokeWidth = 1f; stroke.alpha = (stroke.alpha * a).toInt()
                        nc.drawRoundRect(x + 0.5f, y + 0.5f, x + rw - 0.5f, y + rh - 0.5f, r, r, stroke)
                        if (clipped) nc.restore()
                        nc.save(); nc.clipRect(x, y, x + rw, y + rh)
                        nc.restore()
                        continue
                    }
                    val fc = parseColor(n.optString("fill"), 0)
                    fill.color = fc; fill.alpha = (android.graphics.Color.alpha(fc) * a).toInt().coerceIn(0, 255)
                    if (android.graphics.Color.alpha(fill.color) > 0) nc.drawRoundRect(x, y, x + rw, y + rh, r, r, fill)
                    val sc = parseColor(n.optString("stroke"), 0)
                    val sw = n.optDouble("sw", 0.0).toFloat()
                    if (sw > 0f && android.graphics.Color.alpha(sc) > 0) { stroke.color = sc; stroke.alpha = (android.graphics.Color.alpha(sc) * a).toInt().coerceIn(0, 255); stroke.strokeWidth = sw; nc.drawRoundRect(x, y, x + rw, y + rh, r, r, stroke) }
                }
                "circle" -> {
                    val cx = n.optDouble("cx").toFloat(); val cy = n.optDouble("cy").toFloat(); val r = n.optDouble("r").toFloat()
                    val fc = parseColor(n.optString("fill"), 0); fill.color = fc; fill.alpha = (android.graphics.Color.alpha(fc) * a).toInt().coerceIn(0, 255)
                    if (android.graphics.Color.alpha(fill.color) > 0) nc.drawCircle(cx, cy, r, fill)
                    val sc = parseColor(n.optString("stroke"), 0); val sw = n.optDouble("sw", 0.0).toFloat()
                    if (sw > 0f && android.graphics.Color.alpha(sc) > 0) { stroke.color = sc; stroke.alpha = (android.graphics.Color.alpha(sc) * a).toInt().coerceIn(0, 255); stroke.strokeWidth = sw; nc.drawCircle(cx, cy, r, stroke) }
                }
                "line" -> {
                    val sc = parseColor(n.optString("fill"), 0); val sw = n.optDouble("sw", 1.0).toFloat()
                    stroke.color = sc; stroke.alpha = (android.graphics.Color.alpha(sc) * a).toInt().coerceIn(0, 255); stroke.strokeWidth = sw
                    nc.drawLine(n.optDouble("x1").toFloat(), n.optDouble("y1").toFloat(), n.optDouble("x2").toFloat(), n.optDouble("y2").toFloat(), stroke)
                }
                "text" -> {
                    val tx = n.optDouble("x").toFloat(); val ty = n.optDouble("y").toFloat(); val tw = n.optDouble("w").toFloat(); val th = n.optDouble("h").toFloat()
                    val size = n.optDouble("size", 14.0).toFloat(); val text = n.optString("text")
                    val fc = parseColor(n.optString("fill"), 0); tp.color = fc; tp.alpha = (android.graphics.Color.alpha(fc) * a).toInt().coerceIn(0, 255)
                    tp.textSize = size; tp.typeface = if (n.optBoolean("bold", false)) bold else normal
                    val align = n.optInt("align", 0)
                    tp.textAlign = when (align) { 1 -> android.graphics.Paint.Align.CENTER; 2 -> android.graphics.Paint.Align.RIGHT; else -> android.graphics.Paint.Align.LEFT }
                    val px = when (align) { 1 -> tx + tw / 2f; 2 -> tx + tw; else -> tx }
                    val fm = tp.fontMetrics
                    val step = size * 1.35f
                    val lines = text.split("\n")
                    val base = ty + th / 2f - (lines.size - 1) * step / 2f - (fm.ascent + fm.descent) / 2f
                    for ((li, line) in lines.withIndex()) {
                        val shown = ellipsize(tp, line, if (tw > 0f) tw else 1e6f)
                        nc.drawText(shown, px, base + li * step, tp)
                    }
                }
            }
            if (clipped) nc.restore()
        }
        nc.restore()
    }
}

private fun ellipsize(p: android.graphics.Paint, text: String, maxWidth: Float): String {
    if (text.isEmpty() || p.measureText(text) <= maxWidth) return text
    val ell = "…"
    var lo = 0; var hi = text.length
    while (lo < hi) {
        val mid = (lo + hi + 1) / 2
        if (p.measureText(text, 0, mid) + p.measureText(ell) <= maxWidth) lo = mid else hi = mid - 1
    }
    return text.substring(0, lo) + ell
}
