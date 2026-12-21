package com.extractkit.app

import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.graphics.nativeCanvas

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.viewModels
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import rikka.shizuku.Shizuku
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Outline
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.asComposeRenderEffect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.sp
import androidx.compose.material3.Text
import com.kyant.backdrop.backdrops.rememberLayerBackdrop
import com.kyant.backdrop.drawBackdrop
import com.kyant.backdrop.effects.blur
import com.kyant.backdrop.effects.vibrancy
import com.kyant.backdrop.effects.colorControls
import com.kyant.backdrop.effects.lens
import com.kyant.backdrop.backdrops.layerBackdrop
import com.kyant.backdrop.highlight.Highlight
import com.kyant.backdrop.shadow.Shadow
import com.kyant.shapes.RoundedRectShape
import kotlin.math.roundToInt

/** su -c id 的输出里是否真的拿到了 uid=0（"uid=2000" 不算）。 */
internal fun parseSuUid(output: String): Boolean =
    output.lineSequence().any { line ->
        line.contains("uid=0(") || line.trim().startsWith("uid=0 ")
    }

private val MANAGERS = linkedMapOf(
    "com.sukisu.ultra" to "SukiSU",
    "io.milksu.manager" to "MilkSU",
    "com.milkcode" to "MilkSU",
    "me.weishu.kernelsu" to "KernelSU",
    "com.resukisu.resukisu" to "BakaSU",
    "com.ghostlock.ksu" to "GhostLock KSU",
    "org.bakasu.bakasu" to "KernelSU Next",
    // KowSU（AXML 包名 com.kowx712.supermanager，应用名 KowSU）：ko 内置动态管理器，
    // 53361 链 9.532 起允许直接选它。
    "com.kowx712.supermanager" to "KowSU",
    "dev.maplesu.manager" to "MapleSU",
    "com.rifsxd.ksunext" to "KernelSU Next (ksunext)",
    "com.xecpro.kernel" to "XecPro",
    "com.sukisu.nova" to "SukiSU Nova",
    "com.kaixin.ksu" to "KaixinKSU",
)

internal enum class SheetKind { BACKEND, MANAGER, LOG, SUPPORT, KERNEL, LOADER }

internal fun UiSheet.toSheetKind(): SheetKind = when (this) {
    UiSheet.BACKEND -> SheetKind.BACKEND
    UiSheet.MANAGER -> SheetKind.MANAGER
    UiSheet.LOG -> SheetKind.LOG
    UiSheet.SUPPORT -> SheetKind.SUPPORT
    UiSheet.KERNEL -> SheetKind.KERNEL
    UiSheet.LOADER -> SheetKind.LOADER
}

class GlassMainActivity : ComponentActivity() {

    private val model: RunModel by viewModels()

    private val permListener = Shizuku.OnRequestPermissionResultListener { _, grantResult ->
        model.log("· Shizuku grant result: ${if (grantResult == 0) "allowed" else "denied"}($grantResult)")
        model.refresh()
    }

    private val binderUp = Shizuku.OnBinderReceivedListener {
        model.log("· Shizuku binder is up")
        model.refresh()
    }

    private val binderDown = Shizuku.OnBinderDeadListener {
        model.log("· Shizuku binder went down")
        model.refresh()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        EkTheme.load(this)
        val device = "${Build.MANUFACTURER} ${Build.MODEL}".replaceFirstChar { it.uppercase() }
        val kernel = System.getProperty("os.version") ?: "?"
        val backendPrefs = getSharedPreferences("backend", Context.MODE_PRIVATE)
        val legalPrefs = getSharedPreferences(DISCLAIMER_PREFS, Context.MODE_PRIVATE)
        if (backendPrefs.contains("useWacom") && !backendPrefs.contains("useEk99491tracefs")) {
            backendPrefs.edit()
                .putBoolean("useEk99491tracefs", backendPrefs.getBoolean("useWacom", false))
                .remove("useWacom")
                .apply()
        }
        runCatching { Shizuku.addRequestPermissionResultListener(permListener) }
        runCatching { Shizuku.addBinderReceivedListener(binderUp) }
        runCatching { Shizuku.addBinderDeadListener(binderDown) }

        setContent {
            AdaptiveScreen {
            // 主题动画与状态栏反色都搬进 ThemeRuntime：根作用域不再读 EkTheme.dark，
            // 按下开关时就不用整屏重组一次（那一下正是"刚切换时卡一下"）。
            val barTint = androidx.compose.runtime.remember {
                { dark: Boolean ->
                    if (Build.VERSION.SDK_INT >= 30) {
                        val bars = android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                            android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                        window.insetsController?.setSystemBarsAppearance(if (dark) 0 else bars, bars)
                    }
                }
            }
            ThemeRuntime(barTint)
            // 420ms 后解冻背景/星空时间相位，避免背景逐帧漂移逼着玻璃重复采样模糊。
            var entered by remember { mutableStateOf(false) }
            var disclaimerAgreed by remember {
                mutableStateOf(disclaimerAccepted(legalPrefs.getInt(DISCLAIMER_KEY, 0)))
            }
            LaunchedEffect(Unit) {
                kotlinx.coroutines.delay(420L)
                entered = true
            }
            val ui = UiStore.view
            val sheet = ui.sheet?.toSheetKind()
            val tab = ui.tab.toMainTab()
            // 下载完成后的 1300ms 停留 / 620ms 退场由 ui-rust 的时钟推进，这里只负责驱动 tick。
            LaunchedEffect(Unit) {
                while (true) {
                    UiStore.tick()
                    kotlinx.coroutines.delay(50L)
                }
            }
            var backendEk99491tracefs by remember { mutableStateOf(backendPrefs.getBoolean("useEk99491tracefs", false)) }
            var backendEk99235 by remember { mutableStateOf(backendPrefs.getBoolean("useEk99235", false)) }
            var backendEk143204 by remember { mutableStateOf(backendPrefs.getBoolean("useEk143204", false)) }
            var backendEk98260 by remember { mutableStateOf(backendPrefs.getBoolean("useEk98260", false)) }
            var backendEk99490 by remember { mutableStateOf(backendPrefs.getBoolean("useEk99490", false)) }
    var backendEk by remember { mutableStateOf(backendPrefs.getBoolean("useEk53361", false)) }
            var backendEk99491tracefsMode by remember {
                mutableStateOf(backendPrefs.getString("wacomMode", "tracefs") ?: "tracefs")
            }
            val adapt = remember(backendEk99491tracefs, backendEk99235, backendEk, backendEk143204, backendEk98260, backendEk99490, kernel) {
                adaptLabel(kernel, backendEk99491tracefs, backendEk, backendEk99235, backendEk143204, backendEk98260, backendEk99490)
            }
            val choice = remember(model.rooted, sheet) {
                val ov = managerOverride()
                // 手动选的应用可能不在已知 8 家里，名字从 PackageManager 取，别直接显示包名
                val labels = if (ov != null && ov !in MANAGERS) {
                    MANAGERS + mapOf(ov to appLabel(ov))
                } else MANAGERS
                ManagerChooser.choose(ov, installedPkgs(), MANAGERS.keys.toList(), labels)
            }
            // 9.66x（用户 m03701）：53361 链不再限制管理器品牌 —— 注册交给管理器自己的
            // ksud late-load，谁装了都能用；forEk53361 现在永不返回 null，所以不再需要 ?: choice。
            val runChoice = remember(backendEk, backendEk143204, backendEk98260, backendEk99490, sheet, model.rooted) {
                when {
                    // 143204 与 53361 一样要吃管理器包里的 ksud（libksud.so / ksud 二进制），
                    // 所以同样先按 KSU 家族排序。
                    backendEk || backendEk143204 || backendEk98260 || backendEk99490 -> ManagerChooser.forEk53361(
                        installedPkgs(), MANAGERS.keys.toList(), MANAGERS, managerOverride(),
                    )
                    else -> choice
                }
            }
            val lifecycleOwner = LocalLifecycleOwner.current

            LaunchedEffect(Unit) { model.refresh() }

            DisposableEffect(lifecycleOwner) {
                val obs = LifecycleEventObserver { _, event ->
                    if (event == Lifecycle.Event.ON_RESUME) model.refresh()
                }
                lifecycleOwner.lifecycle.addObserver(obs)
                onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
            }

            // 一点「开始提权」就把运行日志推上来，进度直接可见
            LaunchedEffect(model.busy) {
                if (model.busy) UiStore.openSheet(UiSheet.LOG)
            }

            // 或者用户点状态栏进去；App 只管把 ksud 装好并把结论写清楚。

            LaunchedEffect(model.openApp) {
                val pkg = model.consumeOpenApp() ?: return@LaunchedEffect
                val intent = packageManager.getLaunchIntentForPackage(pkg)
                if (intent != null) {
                    startActivity(intent)
                    // 从 Shizuku 回来时 ON_RESUME 会再刷一次；这里多兜一层，防止某些 ROM 不回调
                    model.refresh()
                } else {
                    model.log("! Shizuku ($pkg) is not installed")
                }
            }

            // 日志随时可开：面板自己会去读落盘历史（默认最新一份 = 上次提权），
            // 没提权过也能开，里面提示"还没有日志"。
            val openLog: () -> Unit = { UiStore.openSheet(UiSheet.LOG) }
            val runPrefs = remember { getSharedPreferences("run", MODE_PRIVATE) }
            var loaderMode by remember { mutableStateOf(backendPrefs.getString("loaderMode", "kopatch") ?: "kopatch") }
            val safeMode = ui.safeMode
            LaunchedEffect(Unit) { UiStore.setSafeMode(runPrefs.getBoolean("safe_mode", false)) }
            val pageBackdrop = com.kyant.backdrop.backdrops.rememberLayerBackdrop()
            val reducedMotion = rememberReducedMotion()
            // 没授权时左边的「开始提权」缩成小闪电圆钮、右边的「日志」摊成图标加文字的长胶囊，两者来回互换；
            // 点那颗闪电圆钮会抖一下（表示此刻点不动），并顺手执行横幅那个动作（去装 / 去授权）。
            // 授权回来后圆钮自动变回「开始提权」，点下去不推文件不起链 —— 起跑本身仍由链的门口判据决定。
            val authAction = model.banner.action
            val needsAuth = authAction == BannerAction.REQUEST_PERM || authAction == BannerAction.INSTALL_SHIZUKU
            val authorized = !needsAuth
            // 没装 / 包被隐藏就退到商店，再退到官网；每条分支都留一行日志，不再只有一句 not installed。
            val launchShizuku: () -> Unit = {
                val i = packageManager.getLaunchIntentForPackage(SHIZUKU_PKG)
                if (i != null) {
                    startActivity(i)
                } else {
                    val market = Intent(
                        Intent.ACTION_VIEW,
                        android.net.Uri.parse("market://details?id=$SHIZUKU_PKG"),
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    val web = Intent(
                        Intent.ACTION_VIEW,
                        android.net.Uri.parse("https://shizuku.rikka.app/"),
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    if (runCatching { startActivity(market) }.isSuccess) {
                        model.log("! Shizuku ($SHIZUKU_PKG) not installed; opened the store page")
                    } else if (runCatching { startActivity(web) }.isSuccess) {
                        model.log("! Shizuku ($SHIZUKU_PKG) not installed; opened https://shizuku.rikka.app/")
                    } else {
                        model.log("! Shizuku ($SHIZUKU_PKG) not installed and no store/web handler")
                    }
                }
            }
            val handleBanner: (BannerAction) -> Unit = { a ->
                when (a) {
                    BannerAction.INSTALL_SHIZUKU -> launchShizuku()
                    BannerAction.REQUEST_PERM -> model.requestPermission()
                    BannerAction.OPEN_MANAGER -> {
                        // manager is unknown; fall back to the one the run recorded.
                        val pkg = runChoice.pkg ?: model.okManagerPkg
                        val i = pkg?.let { packageManager.getLaunchIntentForPackage(it) }
                        if (i != null) startActivity(i) else UiStore.openSheet(UiSheet.MANAGER)
                    }
                    BannerAction.SHOW_LOG -> openLog()
                    BannerAction.NONE -> Unit
                }
            }
            androidx.compose.runtime.CompositionLocalProvider(
                LocalBackdrop provides pageBackdrop,
                LocalGlassReducedMotion provides reducedMotion,
            ) {
            GlassHome(
                entered = entered,
                pageBackdrop = pageBackdrop,
                onTheme = { EkTheme.toggle(this) },
                device = device,
                kernel = kernel,
                manager = runChoice.summary,
                managerLocked = false,
                backendLabel =
            backendOf(
                backendEk99491tracefs, backendEk99491tracefsMode, backendEk, backendEk99235,
                ek143204 = backendEk143204,
                ek98260 = backendEk98260,
                ek99490 = backendEk99490,
            ),
                adaptLabel = adapt,
                banner = model.banner,
                busy = model.busy,
                authorized = authorized,
                warn = needsAuth,
                safeMode = safeMode,
                onSafeMode = { on ->
                    UiStore.setSafeMode(on)
                    runPrefs.edit().putBoolean("safe_mode", on).apply()
                },
                onLog = openLog,
                onBanner = { handleBanner(model.banner.action) },
                // 真跳 Shizuku（没装就跳商店），授权回来后按钮自动变回长形态再起跑。
                // 授权正常时仍不看授权，起跑交给链自己的门口判据（9.673 用户第 1 条）。
                onRun = {
                    if (needsAuth) {
                        model.log("! 环境受限：先完成 Shizuku 授权再开始提权")
                        if (authAction == BannerAction.INSTALL_SHIZUKU) {
                            launchShizuku()
                        } else {
                            model.requestPermission()
                            model.openShizuku()
                        }
                    } else {
                        model.start(runChoice.pkg)
                    }
                },
                onBackend = { UiStore.openSheet(UiSheet.BACKEND) },
                onManager = { UiStore.openSheet(UiSheet.MANAGER) },
                onSupport = { UiStore.openSheet(UiSheet.SUPPORT) },
                onKernel = { UiStore.openSheet(UiSheet.KERNEL) },
                loaderLabel = when {
                    backendEk99490 -> "仅 kopatch（固定）"
                    loaderMode == "lateload" -> "ksud late-load"
                    else -> "kopatch → finit_module"
                },
                loaderLocked = backendEk99490,
                onLoader = { if (!backendEk99490) UiStore.openSheet(UiSheet.LOADER) },
            )

            // 关闭时保留最后一帧内容做「收下去」动画：sheet 变 null 但 held 还记着是谁
            val held = ui.sheetHeld?.toSheetKind()
            BackHandler(enabled = sheet != null) { UiStore.closeSheet() }

            // 遮罩单独一层。退出不等待、不 hold：从关闭的第一帧开始按时间匀速退场到零，
            // 与面板原来的定时下滑同时启动；关闭途中再次打开则从当前亮度无缝淡回。
            val scrimAlpha = androidx.compose.runtime.remember { androidx.compose.animation.core.Animatable(0f) }
            androidx.compose.runtime.LaunchedEffect(sheet, reducedMotion) {
                if (sheet != null) {
                    scrimAlpha.animateTo(
                        1f,
                        androidx.compose.animation.core.tween(
                            durationMillis = if (reducedMotion) 90 else GlassMotion.SCRIM_ENTER_MS,
                            easing = GlassMotion.EASE_OUT,
                        ),
                    )
                } else {
                    scrimAlpha.animateTo(
                        0f,
                        androidx.compose.animation.core.tween(
                            durationMillis = if (reducedMotion) 160 else GlassMotion.SCRIM_EXIT_MS,
                            easing = androidx.compose.animation.core.LinearEasing,
                        ),
                    )
                }
            }
            if (scrimAlpha.value > 0.001f) {
                val scrimColor = paletteFor(EkTheme.mixCoarse).scrim
                Box(
                    Modifier
                        .fillMaxSize()
                        .background(scrimColor.copy(alpha = scrimColor.alpha * scrimAlpha.value))
                        .clickable(
                            interactionSource = remember { androidx.compose.foundation.interaction.MutableInteractionSource() },
                            indication = null,
                        ) { UiStore.closeSheet() },
                )
            }
            // 沿用原来的定时弹出：从屏幕下沿滑入并淡入，退出下滑并淡出，全程无弹簧。
            // 系统“移除动画”时只做短淡入淡出，不做位移。
            val sheetEnter = if (reducedMotion) {
                androidx.compose.animation.fadeIn(
                    animationSpec = androidx.compose.animation.core.tween(180, easing = GlassMotion.EASE_OUT),
                )
            } else {
                androidx.compose.animation.slideInVertically(
                    initialOffsetY = { it },
                    animationSpec = androidx.compose.animation.core.tween(
                        GlassMotion.SHEET_ENTER_MS,
                        easing = GlassMotion.EASE_DRAWER,
                    ),
                ) + androidx.compose.animation.fadeIn(
                    animationSpec = androidx.compose.animation.core.tween(
                        GlassMotion.SHEET_FADE_IN_MS,
                        easing = GlassMotion.EASE_OUT,
                    ),
                )
            }
            val sheetExit = if (reducedMotion) {
                androidx.compose.animation.fadeOut(
                    animationSpec = androidx.compose.animation.core.tween(160, easing = GlassMotion.EASE_OUT),
                )
            } else {
                androidx.compose.animation.slideOutVertically(
                    targetOffsetY = { it },
                    animationSpec = androidx.compose.animation.core.tween(
                        GlassMotion.SHEET_EXIT_MS,
                        easing = GlassMotion.EASE_OUT,
                    ),
                ) + androidx.compose.animation.fadeOut(
                    animationSpec = androidx.compose.animation.core.tween(
                        GlassMotion.SHEET_FADE_OUT_MS,
                        easing = GlassMotion.EASE_OUT,
                    ),
                )
            }
            androidx.compose.animation.AnimatedVisibility(
                visible = sheet != null,
                enter = sheetEnter,
                exit = sheetExit,
            ) {
                when (held) {
                    SheetKind.BACKEND -> BackendSheet(onClose = {
                        UiStore.closeSheet()
                        backendEk99491tracefs = backendPrefs.getBoolean("useEk99491tracefs", false)
                        backendEk99235 = backendPrefs.getBoolean("useEk99235", false)
                        backendEk143204 = backendPrefs.getBoolean("useEk143204", false)
                        backendEk98260 = backendPrefs.getBoolean("useEk98260", false)
                        backendEk99490 = backendPrefs.getBoolean("useEk99490", false)
            backendEk = backendPrefs.getBoolean("useEk53361", false)
                        backendEk99491tracefsMode = backendPrefs.getString("wacomMode", "tracefs") ?: "tracefs"
                        loaderMode = backendPrefs.getString("loaderMode", "kopatch") ?: "kopatch"
                    })
                    SheetKind.MANAGER -> ManagerSheet(
                        ek = backendEk || backendEk143204 || backendEk98260 || backendEk99490,
                        onClose = { UiStore.closeSheet(); model.refresh() },
                    )
                    SheetKind.LOG -> LogSheet(onClose = { UiStore.closeSheet() }, memory = model.logs)
                    SheetKind.SUPPORT -> SupportSheet(onClose = { UiStore.closeSheet() })
                    SheetKind.KERNEL -> KernelSheet(
                        wacom = backendEk99491tracefs,
                        ek = backendEk,
                        ek99235 = backendEk99235,
                        ek143204 = backendEk143204,
                        ek98260 = backendEk98260,
                        ek99490 = backendEk99490,
                        onClose = { UiStore.closeSheet() },
                    )
                    SheetKind.LOADER -> LoaderSheet(
                        onClose = { UiStore.closeSheet() },
                        selected = loaderMode,
                        onSelect = {
                            loaderMode = it
                            backendPrefs.edit().putString("loaderMode", it).apply()
                            UiStore.closeSheet()
                        },
                    )
                    null -> Unit
                }
            }
            // ── 网页 #toast 玻璃提示层 ──
            // 文案与 1800ms 停留时钟都在 ui-rust（show_toast / tick），这里只画进出过渡：
            // opacity .22s ease + transform .28s cubic-bezier(.34,1.4,.5,1)，起点 translateY(14dp) scale(.96)。
            val heldToast = remember { mutableStateOf("") }
            SideEffect { if (ui.toast.isNotEmpty()) heldToast.value = ui.toast }
            val toastDensity = LocalDensity.current
            val toastPx = with(toastDensity) { 16.dp.toPx() }
            val toastShape = remember(toastPx) { RoundedRectShape(toastPx) }
            val toastOffset = with(toastDensity) { 18.dp.roundToPx() }
            // 改成整层 alpha 恒为 1，只走缩放 + 上浮，颜色全程一致。退场仍淡出（走掉了就无所谓）。
            val toastEnter = if (reducedMotion) {
                androidx.compose.animation.EnterTransition.None
            } else {
                androidx.compose.animation.scaleIn(initialScale = 0.96f, animationSpec = GlassMotion.toastIn()) +
                    androidx.compose.animation.slideInVertically(
                        initialOffsetY = { toastOffset },
                        animationSpec = tween<androidx.compose.ui.unit.IntOffset>(GlassMotion.TOAST_ENTER_MS, easing = GlassMotion.EASE_OUT),
                    )
            }
            val toastExit = if (reducedMotion) {
                androidx.compose.animation.fadeOut(animationSpec = tween(140, easing = GlassMotion.EASE_OUT))
            } else {
                androidx.compose.animation.fadeOut(animationSpec = tween(GlassMotion.TOAST_EXIT_MS, easing = GlassMotion.EASE_OUT)) +
                    androidx.compose.animation.scaleOut(targetScale = 0.985f, animationSpec = GlassMotion.toastOut()) +
                    androidx.compose.animation.slideOutVertically(
                        targetOffsetY = { toastOffset },
                        animationSpec = tween<androidx.compose.ui.unit.IntOffset>(GlassMotion.TOAST_EXIT_MS, easing = GlassMotion.EASE_OUT),
                    )
            }
            val toastBottomPad = tabBarBottomPadding() + TAB_BAR_HEIGHT_DP.dp
            Box(
                Modifier.fillMaxSize().padding(bottom = toastBottomPad).clipToBounds(),
                contentAlignment = Alignment.BottomCenter,
            ) {
                androidx.compose.animation.AnimatedVisibility(
                    visible = ui.toast.isNotEmpty(),
                    enter = toastEnter,
                    exit = toastExit,
                ) {
                    val pal = paletteFor(EkTheme.mixCoarse)
                    Box(
                        Modifier.padding(bottom = 10.dp).glassSheet(
                            pageBackdrop, toastShape, EkTheme.dark, static = false,
                            castShadow = false,
                        ).padding(horizontal = 18.dp, vertical = 12.dp),
                    ) {
                        Text(
                            heldToast.value,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = pal.ink,
                            maxLines = 2,
                        )
                    }
                }
            }
            }
            // ── 首次启动免责声明：整层盖在主界面之上，确认后淡出露出已就绪的首页 ──
            DisclaimerGate(
                accepted = disclaimerAgreed,
                backdrop = pageBackdrop,
                onAccepted = {
                    legalPrefs.edit().putInt(DISCLAIMER_KEY, DISCLAIMER_VERSION).apply()
                    disclaimerAgreed = true
                },
            )
            }
        }
    }

    override fun onDestroy() {
        runCatching { Shizuku.removeRequestPermissionResultListener(permListener) }
        runCatching { Shizuku.removeBinderReceivedListener(binderUp) }
        runCatching { Shizuku.removeBinderDeadListener(binderDown) }
        super.onDestroy()
    }

    /** 文案：按当前链判「已适配 / 需补什么」；9.688 起没有 98260 的 cfg 分支。 */
    private fun adaptLabel(
        kernel: String,
        wacom: Boolean = false,
        ek: Boolean = false,
        ek99235: Boolean = false,
        ek143204: Boolean = false,
        ek98260: Boolean = false,
        ek99490: Boolean = false,
    ): String {
        // 执行链路一换，这里跟着换：内核适配只报当前链路真正能跑的内核
        if (ek99490 || ek98260) {
            val kind = if (ek99490) ChainKind.EK99490 else ChainKind.EK98260
            return if (M6Runner.profileFor(kind, kernel, this@GlassMainActivity) != null) "已适配" else "无此内核 profile"
        }
        if (ek143204) {
            // 143204 是五条链里判据最死的：上游 uar 用 strcmp 整串比对 uname -r，
            // 没有前缀/KMI/家族回落，所以这里只有两态 —— 在表内 / 不在表内。
            return if (Ek143204Table.forRelease(kernel) != null) "已适配" else "无此内核 profile"
        }
        if (ek99235) {
            // 三态而不是两态：表内有这条内核但随包缺 53361 kaslr profile 时（g52c2/g5fd3），
            // 默认调用会在 Ek99235.run 启动前以 EK99235_NO_KASLR 快速失败 —— 先说要补什么，
            // 别让「已适配」把人骗去跑一轮。
            val calibrated = runCatching { EkSymsStore.textFor(this, kernel) }.getOrNull() != null
            return when (Ek99235Table.readiness(kernel, localCalibrated = calibrated)) {
                Ek99235Table.Readiness.READY -> "已适配"
                Ek99235Table.Readiness.NEEDS_KASLR -> "需补 kaslr 标定"
                Ek99235Table.Readiness.NEEDS_CALIBRATION -> "需标定"
            }
        }
        if (ek) {
            // 53361 吃的是 per-build profile（build token 精确匹配），与 99491 的家族表无关；
            // 这一支必须独立，否则选 53361 时主页会显示 6.12 那套判据。
            val hit = Ek53361Table.forKernel(kernel)
            // 只说明「本机这颗在表里」，不报 bindko / 实测 / 来源这些过程判据。
            if (hit != null) return "已适配"
            // 表外内核只要本机标定过、且该 KMI 有随包模板，引擎会用本机符号表现场生成 profile。
            val kmi = Ek53361Table.kmiOf(kernel)
            val calibrated = runCatching { EkSymsStore.textFor(this, kernel) }.getOrNull() != null
            return when {
                calibrated && Ek53361Gen.supports(kmi) -> "已适配"
                calibrated -> "需可解析版本"
                else -> "需标定"
            }
        }
        // 所以这里不再看 prefs 里的 useEk99491tracefs，落到这里就是 99491。
        run {
            // RelMatch 认同一颗内核）、本机标定产物、旧的 WacomCalibrated 前缀名单。
            // 之前这里只看旧前缀名单（只有 6.6 那一条），6.12/6.1 明明内置了也显示
            // 「会拒跑」，是显示层的假警报。
            if (WacomBuiltin.forKernel(kernel) != null) return "已适配"
            if (runCatching { WacomCalibStore.bytesFor(this, kernel) }.getOrNull() != null) {
                return "已适配"
            }
            if (CalibMatch.profileFor(kernel, WacomCalibrated.RELEASES) != null) {
                return "已适配"
            }
            return "需标定"
        }
    }

    private fun open(cls: Class<*>, autorun: Boolean = false) {
        startActivity(Intent(this, cls).putExtra("autorun", autorun))
    }

    private fun appLabel(pkg: String): String =
        runCatching {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        }.getOrDefault(pkg)

    private fun installedPkgs(): Set<String> =
        packageManager.getInstalledPackages(0).map { it.packageName }.toSet()

    /** 手动指定的管理器：只要还装着就用它（选谁是用户的事，这里只清理「已卸载」的残留）。 */
    private fun managerOverride(): String? {
        val prefs = getSharedPreferences("manager", MODE_PRIVATE)
        val pkg = prefs.getString("pkg", null)?.takeIf { it.isNotBlank() } ?: return null
        val installed = runCatching { packageManager.getApplicationInfo(pkg, 0) }.isSuccess
        if (!installed) {
            prefs.edit().remove("pkg").remove("manual").apply()
            return null
        }
        return pkg
    }
}

/**
 * 主题切换的运行时：动画与状态栏反色只在这里读 EkTheme.dark。
 * 抽成一个独立 composable，是为了让"按下开关"只重组这一小块，
 * 而不是把整个 setContent 连同几十个 Text 一起重组 —— 那一下正是切换瞬间的掉帧来源。
 */
@Composable
private fun ThemeRuntime(barTint: (Boolean) -> Unit) {
    val dark = EkTheme.dark
    val reducedMotion = LocalGlassReducedMotion.current
    // 用 animate 直接写 State，而不是读一个 State 再回写：
    // 后者每帧都会让整个作用域重组、动画 spec 重建 → 动画被反复重启（会卡在半路）。
    LaunchedEffect(dark, reducedMotion) {
        val target = if (dark) 1f else 0f
        if (reducedMotion) {
            // 减弱动态：不做揭示圆扩散，直接切到目标主题。
            EkTheme.mix = target
            EkTheme.mixCoarse = target
        } else {
            androidx.compose.animation.core.animate(
                initialValue = EkTheme.mix,
                targetValue = target,
                animationSpec = androidx.compose.animation.core.tween(
                    durationMillis = 420,
                    easing = androidx.compose.animation.core.FastOutSlowInEasing,
                ),
            ) { v, _ ->
                // 细档位：只被绘制读（揭示圆、星空），每帧都更新
                EkTheme.mix = v
                // 粗档位：16 档，跨档才写，重组最多 16 次而不是每帧一次
                val q = kotlin.math.round(v * 24f) / 24f
                if (q != EkTheme.mixCoarse) EkTheme.mixCoarse = q
            }
            // 收尾对齐到目标值，避免圆停在 0.999 或 0.001
            EkTheme.mix = target
            EkTheme.mixCoarse = target
        }
    }
    LaunchedEffect(dark) { barTint(dark) }
}

@Composable
private fun GlassHome(
    entered: Boolean,
    onTheme: () -> Unit,
    device: String,
    kernel: String,
    manager: String,
    /** 该行是否变灰不可点；6.1 强制签名内核仅支持 KernelSU，禁用并给小字说明 */
    managerLocked: Boolean = false,
    backendLabel: String,
    adaptLabel: String,
    banner: Banner,
    busy: Boolean,
    /** 9.675：Shizuku 已授权 → 左边是「开始提权」长胶囊，否则缩成小闪电圆钮（与「日志」互换） */
    authorized: Boolean,
    /** 9.688（用户 m11905）：环境受限时在状态栏标题前画警示动画 */
    warn: Boolean,
    safeMode: Boolean,
    onSafeMode: (Boolean) -> Unit,
    onBanner: () -> Unit,
    onRun: () -> Unit,
    onLog: () -> Unit,
    onBackend: () -> Unit,
    onManager: () -> Unit,
    onSupport: () -> Unit,
    onKernel: () -> Unit,
    pageBackdrop: com.kyant.backdrop.backdrops.LayerBackdrop,
    loaderLabel: String,
    onLoader: () -> Unit,
    loaderLocked: Boolean,
) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val calibVm: CalibrationModel = androidx.lifecycle.viewmodel.compose.viewModel {
        CalibrationModel(ctx.applicationContext as android.app.Application)
    }

    // 标定页的文件选择：用 rememberLauncherForActivityResult 打开 Download/
    val pickBoot = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri -> if (uri != null) calibVm.analyze(ctx.contentResolver, uri) }
    val pickProfile = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri -> if (uri != null) calibVm.importProfile(ctx.contentResolver, uri) }
    val intent = calibVm.shareIntent
    androidx.compose.runtime.LaunchedEffect(intent) {
        if (intent != null) { runCatching { ctx.startActivity(intent) }; calibVm.shareIntent = null }
    }

    // 底栏取景源：把「背景层 + 当前页内容」整屏录进 barBackdrop，底栏玻璃才能模糊透出滚动的卡片
    // （网页 backdrop-filter 取的是底栏背后的一切）。pageBackdrop 仍只录背景层，专供卡片玻璃，
    // 两者分开可避免卡片在录制自身时递归取景。
    val barBackdrop = com.kyant.backdrop.backdrops.rememberLayerBackdrop()
    val tab = UiStore.view.tab.toMainTab()
    Box(Modifier.fillMaxSize()) {
        Box(Modifier.fillMaxSize().layerBackdrop(barBackdrop)) {
        // 背景层只画一份、跨页共用；卡片玻璃从 pageBackdrop 取景。
        VividBackdropLayer(pageBackdrop, entered = entered)
        NightStars(entered = entered)
        // 整页 fade 进场，对应网页 .page{animation:fade .35s ease}；key(tab) 保证每次切页重播。
        androidx.compose.runtime.key(tab) {
        Box(Modifier.fillMaxSize().pageFade()) {
        when (tab) {
            MainTab.HOME -> GlassHomeContent(
                entered, onTheme, device, kernel, manager, managerLocked, backendLabel, adaptLabel,
                banner, busy, warn, authorized, safeMode, onSafeMode, onBanner, onRun, onLog,
                onBackend, onManager, onSupport, onKernel, pageBackdrop,
                loaderLabel, onLoader, loaderLocked,
            )
             MainTab.CALIB -> {
                 Column(
                     Modifier.fillMaxSize()
                         .windowInsetsPadding(WindowInsets.statusBars)
                          // 滚动视口必须一路通到屏幕底：去掉 navigationBars inset 后，
                          // 页内内容才会滚到底栏背后，底栏玻璃才取得到景；
                          // 底部留白改由页内滚动内容的 120dp padding 负责。
                          .padding(start = 18.dp, end = 18.dp, top = 12.dp),
                 ) {
                    TabCalibration(pageBackdrop, { pickBoot.launch(arrayOf("*/*")) }, { pickProfile.launch(arrayOf("*/*")) },
                        { calibVm.saveProfile() }, { calibVm.shareProfile() }, calibVm)
                }
            }
             MainTab.FIND -> {
                 Column(
                     Modifier.fillMaxSize()
                         .windowInsetsPadding(WindowInsets.statusBars)
                          .padding(start = 18.dp, end = 18.dp, top = 12.dp),
                 ) { TabFind(pageBackdrop, device, kernel) }
            }
             MainTab.THANKS -> {
                 Column(
                     Modifier.fillMaxSize()
                         .windowInsetsPadding(WindowInsets.statusBars)
                          .padding(start = 18.dp, end = 18.dp, top = 12.dp),
                 ) { TabThanks(pageBackdrop) }
            }
        }
        }
        }
        }
        // 底栏浮在四页之上，宽度封顶居中；取景源是 barBackdrop（背景 + 页面内容）。
        FloatingTabBar(barBackdrop, tab) { UiStore.selectTab(it.toUiTab()) }
    }
}

@Composable
private fun GlassHomeContent(
    entered: Boolean,
    onTheme: () -> Unit,
    device: String,
    kernel: String,
    manager: String,
    managerLocked: Boolean,
    backendLabel: String,
    adaptLabel: String,
    banner: Banner,
    busy: Boolean,
    warn: Boolean,
    authorized: Boolean,
    safeMode: Boolean,
    onSafeMode: (Boolean) -> Unit,
    onBanner: () -> Unit,
    onRun: () -> Unit,
    onLog: () -> Unit,
    onBackend: () -> Unit,
    onManager: () -> Unit,
    onSupport: () -> Unit,
    onKernel: () -> Unit,
    pageBackdrop: com.kyant.backdrop.backdrops.LayerBackdrop,
    loaderLabel: String,
    onLoader: () -> Unit,
    loaderLocked: Boolean,
) {
    // 真正的 backdrop：先把页面背景录进图层，卡片再从里面“取景”做折射
    val pal = paletteFor(EkTheme.mixCoarse)
    val backdrop = pageBackdrop
    val density = LocalDensity.current
    val cornerPx = with(density) { 30.dp.toPx() }
    val shape = remember(cornerPx) { RoundedRectShape(cornerPx) }
    val homeScroll = rememberScrollState()

    Box(Modifier.fillMaxSize()) {
        // 长内核名 / 多设置项会把面板顶出屏幕：必须能滚，且要避让底部手势栏。
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(homeScroll)
                .windowInsetsPadding(WindowInsets.statusBars)
                .padding(horizontal = 18.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            FadingTitle(scroll = homeScroll, maskColor = pal.card, height = 72.dp) {
                Row(
                    Modifier.fillMaxWidth().cardEnter(0, entered),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "ExtractKit",
                        fontSize = 32.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = pal.ink,
                        modifier = Modifier.weight(1f),
                    )
                    ThemeSwitch(backdrop = backdrop, onTheme = onTheme)
                }
            }

            GlassRow(
                modifier = Modifier.cardEnter(1, entered),
                backdrop = backdrop, shape = shape,
                title = banner.title,
                value = banner.sub,
                busy = busy,
                warn = warn,
                // 提示色（深琥珀）在夜色底色上偏暗，按主题往亮一档插值
                accent = androidx.compose.ui.graphics.lerp(
                    Color(banner.accent),
                    Color(0xFFF8D48A),
                    EkTheme.mixCoarse,
                ),
                onClick = onBanner,
            )

            GlassGroup(backdrop, shape, modifier = Modifier.cardEnter(2, entered)) {
                Row2("设备", device); Row2("内核", kernel)
                ClickRow("内核适配", adaptLabel, onKernel, divider = false)
            }
            GlassGroup(backdrop, shape, modifier = Modifier.cardEnter(3, entered)) {
                ClickRow("执行链路", backendLabel, onBackend)
                ClickRow("更换装载器", loaderLabel, onLoader, enabled = !loaderLocked)
                SafeModeRow(backdrop, safeMode, onSafeMode)
                ClickRow("根管理器", manager, onManager, enabled = !managerLocked)
                ClickRow("支持开发", "您的细微打赏 都是对开发者的支持", onSupport, divider = false)
            }

            // 授权后 = 左长胶囊「开始提权」+ 右圆。宽度由 animateDpAsState + GlassMotion.swap() 过渡，
            // 所以从后台授权回来时两颗钮是「换位」而不是突然换样。
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val longWidth = maxWidth * 0.66f
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    // 一左一右相向而来，碰一下再弹开：胶囊从左边、日志钮从右边
                    Box(Modifier.collideEnter(fromLeft = true, skip = entered)) {
                        // 没授权时这颗是圆钮：onDenied 让它抖一下，并顺手把横幅那个动作做掉（去装 / 去授权）。
                        GlassMorphButton(
                            expanded = authorized,
                            glyph = MorphGlyph.BOLT,
                            label = if (busy) "执行中…" else "开始提权",
                            longWidth = longWidth,
                            backdrop = backdrop,
                            enabled = !busy,
                            onClick = onRun,
                            onDenied = onBanner,
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Box(Modifier.collideEnter(fromLeft = false, skip = entered)) {
                        // 授权前日志是长胶囊（图标 + 文字），授权后让位给「开始提权」缩回圆钮。
                        GlassMorphButton(
                            expanded = !authorized,
                            glyph = MorphGlyph.LOG,
                            label = "日志",
                            longWidth = longWidth,
                            backdrop = backdrop,
                            onClick = onLog,
                        )
                    }
                }
            }
            // 主页内容补底部留白，避免最后一行被浮动的玻璃底栏盖住
            Spacer(Modifier.height(120.dp))
        }
    }
}

@Composable
internal fun Modifier.glass(backdrop: com.kyant.backdrop.Backdrop, shape: com.kyant.shapes.RoundedRectangularShape, static: Boolean = false): Modifier = run {
    // 阴影属于表面本身，始终以固定强度绘制；static 只跳过实时模糊/折射。
    // 外层入场/退场的 alpha、位移、缩放会连同阴影一起变换，不再等 static=false 后才把阴影补出来。
    return@run this.drawBackdrop(
        backdrop = backdrop,
        shape = { shape },
        effects = {
            // 动画期（static=true）跳过实时采样效果；静止后恢复真玻璃，变换完全同步。
            if (!static) {
                vibrancy()
                blur(14.dp.toPx())
                lens(10.dp.toPx(), 16.dp.toPx())
            }
        },
        highlight = { Highlight.Default.copy(alpha = if (EkTheme.dark) 0.16f else 0.24f) },
        shadow = { Shadow.Default.copy(radius = 18.dp, alpha = if (EkTheme.dark) 1f else 0.8f) },
        innerShadow = null,
        onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).glass) },
        onDrawFront = { glassEdge(shape) },
    )
}

/** 与 glass 同款玻璃：卡片列表用无内阴影版本，外投影只留轻阴影凸显立体，保持简约。 */
@Composable
internal fun Modifier.glassFlat(backdrop: com.kyant.backdrop.Backdrop, shape: com.kyant.shapes.RoundedRectangularShape, static: Boolean = false): Modifier = run {
    // 同 glass：阴影固定在表面这一层里随父动画一起进出，static 仅控制实时采样效果。
    return@run this.drawBackdrop(
        backdrop = backdrop,
        shape = { shape },
        effects = {
            if (!static) {
                vibrancy()
                blur(14.dp.toPx())
                lens(8.dp.toPx(), 12.dp.toPx())
            }
        },
        highlight = { Highlight.Default.copy(alpha = if (EkTheme.dark) 0.16f else 0.24f) },
        shadow = { Shadow.Default.copy(radius = 14.dp, alpha = if (EkTheme.dark) 0.9f else 0.7f) },
        innerShadow = null,
        onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).glass) },
        onDrawFront = { glassEdge(shape) },
    )
}

/**
 * 网页 .glass 的 border:1px solid var(--div) + box-shadow:inset 0 1px 0 rgba(255,255,255,.12)。
 * 画在内容之上（onDrawFront），沿 shape 自己的 outline 走一圈描边。
 */
private fun DrawScope.glassEdge(shape: com.kyant.shapes.RoundedRectangularShape) {
    val outline = shape.createOutline(size, layoutDirection, this)
    if (outline is Outline.Generic) {
        // 清新简约的液态玻璃：1px 清晰描边把边界从浅色底上托出来；日间用更深的冷灰描边，
        // 夜间仍用低透明白（沿用 divider）。避免 0.5dp + 6% 顶光在浅底上互相抵消导致边缘消失。
        val edge = if (EkTheme.dark) paletteFor(EkTheme.mixCoarse).divider else Color(0x1A1A22).copy(alpha = 0.16f)
        drawPath(outline.path, color = edge, style = Stroke(1.dp.toPx()))
        // 顶光必须裁在圆角 outline 内：直接画全宽直线会在圆角两端露出直线端头，看起来像一条横线。
        clipPath(outline.path) {
            drawRect(
                color = Color(0x1FFFFFFF),
                topLeft = Offset(0f, 0f),
                size = Size(size.width, 0.5.dp.toPx()),
            )
        }
    }
}

/**
 * 网页 .glassbar 的 inset 0 1px 0 rgba(255,255,255,.22) 与 ::before（left:12% right:12% top:0 的 1px 横向渐变
 * rgba(255,255,255,.5)）。两条顶光都裁在胶囊 outline 内，圆角两端不会露出直线端头；外圈描边由调用方的
 * .border(1.dp, divider, RoundedCornerShape(32.dp)) 负责，这里不重复画。
 */
private fun DrawScope.glassBarEdge(shape: com.kyant.shapes.RoundedRectangularShape) {
    val outline = shape.createOutline(size, layoutDirection, this)
    if (outline !is Outline.Generic) return
    clipPath(outline.path) {
        drawRect(
            color = Color(0x20FFFFFF),
            topLeft = Offset(0f, 0f),
            size = Size(size.width, 0.5.dp.toPx()),
        )
        val w = size.width * 0.76f
        val x0 = (size.width - w) / 2f
        drawRect(
            brush = Brush.horizontalGradient(
                listOf(Color.Transparent, Color(0x50FFFFFF), Color.Transparent),
                startX = x0,
                endX = x0 + w,
            ),
            topLeft = Offset(x0, 0f),
            size = Size(w, 0.5.dp.toPx()),
        )
    }
}

/** 底栏玻璃：9.648 将模糊降到 5dp，保留 1.8 饱和与薄表面；网页无高光项，highlight = null。 */
@Composable
internal fun Modifier.glassBar(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
): Modifier =
    this.drawBackdrop(
        backdrop = backdrop,
        shape = { shape },
        effects = {
            colorControls(saturation = 1.8f)
            blur(5.dp.toPx())
        },
        highlight = null,
        shadow = {
            Shadow(
                radius = 36.dp,
                offset = DpOffset(0.dp, 14.dp),
                color = Color.Black.copy(alpha = if (EkTheme.dark) 0.20f else 0.10f),
            )
        },
        innerShadow = null,
        onDrawSurface = {
            drawRect(
                // 网页 .glassbar 的 --bar-surface：夜间 rgba(30,33,41,.4)、白天 rgba(235,240,248,.4)。
                if (EkTheme.dark) Color(0xFF1E2129).copy(alpha = 0.40f)
                else Color(0xFFEBF0F8).copy(alpha = 0.40f)
            )
        },
    )

@Composable
private fun GlassGroup(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier
            .fillMaxWidth()
            .glass(backdrop, shape)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content,
    )
}

@Composable
private fun GlassRow(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
    title: String,
    value: String,
    accent: Color,
    busy: Boolean = false,
    warn: Boolean = false,
    onClick: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ink = paletteFor(EkTheme.mixCoarse).ink
    val reducedMotion = LocalGlassReducedMotion.current
    val shownAccent by androidx.compose.animation.animateColorAsState(
        targetValue = accent,
        animationSpec = androidx.compose.animation.core.tween(
            GlassMotion.STATE_MS, easing = GlassMotion.EASE_OUT,
        ),
        label = "glassRowAccent",
    )
    Column(
        modifier
            .fillMaxWidth()
            .glass(backdrop, shape)
            .then(if (onClick != null) Modifier.glassClickable { onClick() } else Modifier)
            .padding(horizontal = 20.dp, vertical = 18.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            // 仅执行中显示：与审批过的网页预览同一套公式/阈值融合；状态栏高度不变，不抖动。
            if (busy) {
                MergeDrops(
                    darkTheme = EkTheme.dark,
                    reducedMotion = reducedMotion,
                    modifier = Modifier.size(36.dp, 33.dp),
                )
                Spacer(Modifier.width(8.dp))
            } else if (warn) {
                // 动作照 DawnUI Essentials 的 Warning：三角形先晃，感叹号从上方落下并回弹，
                // 三角形被压得一沉；2.8 s 一轮。减弱动态时只留静止三角形，不晃不落。
                WarnGlyph(
                    tone = ink,
                    reducedMotion = reducedMotion,
                    // 描边 w*0.062 两侧各半 ⇒ 27×23 dp 盒子里连描边 ≈ 18.9 dp（0.75×23 + 1.7），稳稳压在字高之下。
                    modifier = Modifier.size(27.dp, 23.dp),
                )
                Spacer(Modifier.width(8.dp))
            }
            Text(title, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = ink)
        }
        Spacer(Modifier.height(4.dp))
        Text(value, fontSize = 14.sp, color = shownAccent)
    }
}

/** 0..1 相位按表线性插值，用来复刻 DawnUI Warning 的 keyframes（2.8 s 一轮）。 */
private fun warnTrack(t: Float, vararg ks: Pair<Float, Float>): Float {
    var prevT = ks[0].first
    var prevV = ks[0].second
    for (i in 1 until ks.size) {
        val kt = ks[i].first
        val kv = ks[i].second
        if (t <= kt) {
            if (kt <= prevT) return kv
            val f = ((t - prevT) / (kt - prevT)).coerceIn(0f, 1f)
            return prevV + (kv - prevV) * f
        }
        prevT = kt
        prevV = kv
    }
    return prevV
}

/**
 * 环境受限的警示图标：三角形先左右晃（-4° / +4° / -2.5°），感叹号从上方落下并回弹
 * （0 → -26% → 0 → -6% → 0），三角在落点被压一沉（scaleY 0.90），2.8 s 循环一次。
 * 静态帧（减弱动态）取相位 0.70：三角形正立、感叹号在位。
 * 配色只跟随主题墨色（深色主题白、浅色主题黑），不再跟随强调色（用户 m12678）。
 */
@Composable
private fun WarnGlyph(tone: Color, reducedMotion: Boolean, modifier: Modifier = Modifier) {
    val phaseState = if (reducedMotion) null else
        androidx.compose.animation.core.rememberInfiniteTransition(label = "warnGlyph").animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                animation = tween(2800, easing = androidx.compose.animation.core.LinearEasing),
            ),
            label = "warnPhase",
        )
    Canvas(modifier) {
        // 只在绘制阶段读相位：每帧重绘，不触发组合层重组。
        val phase = phaseState?.value ?: 0.70f
        val w = size.width
        val h = size.height
        val rot = warnTrack(
            phase,
            0f to 0f, 0.06f to -4f, 0.12f to 4f, 0.18f to -2.5f, 0.24f to 0f, 1f to 0f,
        )
        val sx = warnTrack(
            phase,
            0f to 1f, 0.24f to 1f, 0.50f to 1.05f, 0.56f to 1f, 0.61f to 1.02f, 0.65f to 1f, 1f to 1f,
        )
        val sy = warnTrack(
            phase,
            0f to 1f, 0.24f to 1f, 0.50f to 0.90f, 0.56f to 1f, 0.61f to 0.96f, 0.65f to 1f, 1f to 1f,
        )
        val dy = warnTrack(
            phase,
            0f to -1.60f, 0.28f to -1.60f, 0.30f to -1.43f, 0.48f to 0f,
            0.54f to -0.26f, 0.60f to 0f, 0.64f to -0.06f, 0.68f to 0f, 1f to 0f,
        )
        val da = warnTrack(phase, 0f to 0f, 0.28f to 0f, 0.30f to 1f, 0.94f to 1f, 0.96f to 0f, 1f to 0f)
        val cx = w / 2f
        val cy = h * 0.63f
        // 笔画随之从 0.075w 降到 0.062w，否则窄三角里内腔会被描边吃掉。
        val stroke = w * 0.062f
        val tri = Path().apply {
            moveTo(cx, h * 0.13f)
            lineTo(w * 0.77f, h * 0.88f)
            lineTo(w * 0.23f, h * 0.88f)
            close()
        }
        withTransform({
            scale(sx, sy, pivot = Offset(cx, cy))
            rotate(rot, pivot = Offset(cx, cy))
        }) {
            drawPath(tri, tone, style = Stroke(width = stroke, cap = StrokeCap.Round))
        }
        withTransform({ translate(0f, dy * h) }) {
            val glyph = tone.copy(alpha = tone.alpha * da)
            drawLine(
                color = glyph,
                start = Offset(cx, h * 0.42f),
                end = Offset(cx, h * 0.615f),
                strokeWidth = stroke,
                cap = StrokeCap.Round,
            )
            drawCircle(color = glyph, radius = stroke * 0.62f, center = Offset(cx, h * 0.735f))
        }
    }
}

@Composable
private fun ColumnScope.Row2(k: String, v: String) {
    Column {
        Text(k, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = paletteFor(EkTheme.mixCoarse).ink)
        Text(v, fontSize = 13.5.sp, color = paletteFor(EkTheme.mixCoarse).sub)
    }
}

@Composable
private fun ColumnScope.ClickRow(
    k: String,
    v: String,
    onClick: () -> Unit,
    hint: String? = null,
    divider: Boolean = true,
    /** false = 这条链路不吃这一项：整行淡化、不可点，副标题负责说明原因 */
    enabled: Boolean = true,
) {
    val pal = paletteFor(EkTheme.mixCoarse)
    androidx.compose.foundation.layout.Row(
        if (enabled) Modifier.fillMaxWidth().glassClickable(onClick = onClick) else Modifier.fillMaxWidth(),
        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(k, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
                color = if (enabled) pal.ink else pal.faint)
            if (v.isNotBlank()) Text(v, fontSize = 13.5.sp,
                color = if (enabled) pal.sub else pal.faint)
        }
        if (hint != null) Text(hint, fontSize = 12.5.sp, color = pal.faint)
        Text("›", fontSize = 18.sp, color = if (enabled) pal.chevron else pal.faint)
    }
    if (divider) {
        androidx.compose.foundation.layout.Box(
            Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(paletteFor(EkTheme.mixCoarse).divider)
        )
    }
}

/** 安全模式：加载前把已有模块临时 disable，交接完成后再放开。 */
@Composable
private fun ColumnScope.SafeModeRow(
    backdrop: com.kyant.backdrop.Backdrop,
    on: Boolean,
    onChange: (Boolean) -> Unit,
) {
    androidx.compose.foundation.layout.Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text("安全模式", fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = paletteFor(EkTheme.mixCoarse).ink)
            Text(
                if (on) "加载前临时禁用已有模块 并清理残留" else "已有模块保持启用",
                fontSize = 13.5.sp,
                color = paletteFor(EkTheme.mixCoarse).sub,
                maxLines = 1,
            )
        }
        SafeToggle(backdrop, on, onChange)
    }
    androidx.compose.foundation.layout.Box(
        Modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(paletteFor(EkTheme.mixCoarse).divider)
    )
}

/** 开关：48dp 触控区 + 56x32 玻璃胶囊轨道 + 26dp 玻璃圆钮；位置用 220ms ease-out，不会越过轨道。 */
@Composable
private fun SafeToggle(backdrop: com.kyant.backdrop.Backdrop, on: Boolean, onChange: (Boolean) -> Unit) {
    val reduce = LocalGlassReducedMotion.current
    val t by androidx.compose.animation.core.animateFloatAsState(
        targetValue = if (on) 1f else 0f,
        animationSpec = if (reduce) androidx.compose.animation.core.snap<Float>()
            else androidx.compose.animation.core.tween(GlassMotion.STATE_MS, easing = GlassMotion.EASE_OUT),
        label = "safeToggle",
    )
    val trackW = 56.dp
    val trackH = 32.dp
    val knob = 26.dp
    val pad = 3.dp
    val capsule = remember { com.kyant.shapes.CapsuleShape() }
    Box(
        Modifier
            .size(64.dp, 48.dp)
            .glassClickable(onClick = { onChange(!on) }),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            Modifier
                .size(trackW, trackH)
                .glassTrack(backdrop, capsule, t),
            contentAlignment = Alignment.CenterStart,
        ) {
            Box(
                Modifier
                    .padding(horizontal = pad)
                    .offset(x = (trackW - knob - pad * 2) * t)
                    .size(knob)
                    .glassKnob(backdrop, capsule)
            )
        }
    }
}

/** 开关轨道（网页 .sw）：background:var(--track) / .sw.on = var(--ok)，backdrop-filter:blur(8px)。 */
@Composable
private fun Modifier.glassTrack(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
    t: Float,
): Modifier = this.drawBackdrop(
    backdrop = backdrop,
    shape = { shape },
    effects = {
        blur(8.dp.toPx())
    },
    highlight = null,
    shadow = null,
    innerShadow = null,
    onDrawSurface = {
        val pal = paletteFor(EkTheme.mixCoarse)
        drawRect(androidx.compose.ui.graphics.lerp(pal.track, pal.ok, t))
    },
    onDrawFront = { glassEdge(shape) },
)

/** 开关钮（网页 .sw::after）：background:var(--card) + box-shadow:0 2px 6px rgba(0,0,0,.25)。 */
@Composable
private fun Modifier.glassKnob(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
): Modifier = this.drawBackdrop(
    backdrop = backdrop,
    shape = { shape },
    effects = { blur(2.dp.toPx()) },
    highlight = null,
    shadow = {
        Shadow(radius = 6.dp, offset = DpOffset(0.dp, 2.dp), color = Color.Black.copy(alpha = 0.25f))
    },
    innerShadow = null,
    onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).card) },
)

/** 底部两颗：左右各 118dp 相向撞入，欠阻尼弹簧越过原位再弹回；透明先快速淡入，减弱动态时立即到位。 */
@Composable
private fun Modifier.collideEnter(fromLeft: Boolean, skip: Boolean = false): Modifier {
    val reduceMotion = LocalGlassReducedMotion.current
    var shown by remember { mutableStateOf(skip || reduceMotion) }
    LaunchedEffect(skip, reduceMotion) {
        if (skip || reduceMotion) {
            shown = true
        } else {
            kotlinx.coroutines.delay(GlassMotion.COLLIDE_DELAY_MS.toLong())
            shown = true
        }
    }
    // 从各自的来向一路弹簧到 0，而不是只走一小段再刹车：越过 0 的那一刻就是两颗相撞，随后来回余震。
    val travel by androidx.compose.animation.core.animateFloatAsState(
        targetValue = when {
            shown -> 0f
            fromLeft -> -GlassMotion.COLLIDE_TRAVEL_DP.toFloat()
            else -> GlassMotion.COLLIDE_TRAVEL_DP.toFloat()
        },
        animationSpec = if (reduceMotion) androidx.compose.animation.core.snap<Float>()
            else GlassMotion.buttonLift(),
        label = if (fromLeft) "pillDx" else "logDx",
    )
    val fade by androidx.compose.animation.core.animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = if (reduceMotion) androidx.compose.animation.core.snap<Float>()
            else GlassMotion.collideFade(),
        label = if (fromLeft) "pillFade" else "logFade",
    )
    // 落定后不保留图层：否则玻璃投影会被 layout 大小的离屏纹理硬切。
    val animating by remember { derivedStateOf { travel != 0f || fade != 1f } }
    return if (animating) Modifier.shadowSafeLayer(margin = 48.dp) {
        translationX = travel.dp.toPx()
        alpha = fade
    } else this
}

/** 首页卡片依次浮入：间隔 56ms、上移 16dp；位移/depth 由阻尼弹簧落位，透明单独淡入，不整体缩放。 */
@Composable
private fun Modifier.cardEnter(index: Int, skip: Boolean = false): Modifier {
    val reduceMotion = LocalGlassReducedMotion.current
    var shown by remember { mutableStateOf(skip || reduceMotion) }
    LaunchedEffect(skip, reduceMotion) {
        if (skip || reduceMotion) {
            shown = true
        } else {
            kotlinx.coroutines.delay(index * GlassMotion.CARD_STAGGER_MS.toLong())
            shown = true
        }
    }
    val lift by androidx.compose.animation.core.animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = if (reduceMotion) androidx.compose.animation.core.snap<Float>()
            else GlassMotion.cardLift(),
        label = "cardLift$index",
    )
    val fade by androidx.compose.animation.core.animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = if (reduceMotion) androidx.compose.animation.core.snap<Float>()
            else GlassMotion.enter(),
        label = "cardFade$index",
    )
    val animating by remember { derivedStateOf { lift != 1f || fade != 1f } }
    return if (animating) Modifier.shadowSafeLayer(margin = 48.dp) {
        alpha = fade
        translationY = (1f - lift) * GlassMotion.CARD_TRAVEL_DP.dp.toPx()
    } else this
}

/** 整页淡入 + 8dp 上移；9.647 起使用 320ms ease-out，减弱动态时直接显示。 */
@Composable
private fun Modifier.pageFade(): Modifier {
    val reduceMotion = LocalGlassReducedMotion.current
    val p = androidx.compose.runtime.remember { androidx.compose.animation.core.Animatable(0f) }
    androidx.compose.runtime.LaunchedEffect(reduceMotion) {
        p.animateTo(
            1f,
            if (reduceMotion) androidx.compose.animation.core.snap<Float>() else GlassMotion.enter(),
        )
    }
    val animating by remember { derivedStateOf { p.value < 1f } }
    return if (animating) Modifier.shadowSafeLayer(margin = 48.dp) {
        alpha = p.value
        translationY = (1f - p.value) * 8f.dp.toPx()
    } else this
}

/** 圆形钮里的图标：闪电 / 三横线日志。圆钮和长胶囊共用同一份画法。 */
private enum class MorphGlyph { BOLT, LOG }

private fun DrawScope.drawMorphGlyph(glyph: MorphGlyph) {
    val ink = paletteFor(EkTheme.mixCoarse).ink
    val s = size.width / 24f
    when (glyph) {
        MorphGlyph.BOLT -> {
            // 闪电：网页 .pill.main 的 path M13 2L4 14h7l-1 8 9-12h-7z
            val p = Path().apply {
                moveTo(13f * s, 2f * s)
                lineTo(4f * s, 14f * s)
                lineTo(11f * s, 14f * s)
                lineTo(10f * s, 22f * s)
                lineTo(19f * s, 10f * s)
                lineTo(12f * s, 10f * s)
                close()
            }
            drawPath(p, ink)
        }
        MorphGlyph.LOG -> {
            // 网页 .pill.log 的三横线：M4 5h16 / M4 12h16 / M4 19h10
            listOf(5f, 12f, 19f).forEachIndexed { i, fy ->
                drawLine(
                    color = ink,
                    start = Offset(4f * s, fy * s),
                    end = Offset((if (i == 2) 14f else 20f) * s, fy * s),
                    strokeWidth = 2f * s,
                    cap = StrokeCap.Round,
                )
            }
        }
    }
}

/**
 * 9.671：一颗会在「圆形图标钮」与「图标 + 文字长胶囊」之间变形的玻璃按钮。
 *
 * 9.675（用户口径，恢复 9.671）：首页两颗钮按 Shizuku 授权互换 —— 没授权时「开始提权」缩成圆形闪电钮、
 * 「日志」摊成图标 + 文字长胶囊；授权后反过来。宽度走带回弹的弹簧（对齐 DawnUI Shape Morph 的
 * cubic-bezier(.34,1.56,.64,1)），图标从正中滑到左侧落位，文字随宽度淡入；中间态用
 * CapsuleShape 裁掉溢出的文字，圆里不会露出半个字。
 */
@Composable
private fun GlassMorphButton(
    expanded: Boolean,
    glyph: MorphGlyph,
    label: String,
    longWidth: Dp,
    backdrop: com.kyant.backdrop.Backdrop,
    enabled: Boolean = true,
    onClick: () -> Unit,
    onDenied: (() -> Unit)? = null,
) {
    val reduceMotion = LocalGlassReducedMotion.current
    val circle = remember { com.kyant.shapes.CapsuleShape() }
    val density = LocalDensity.current
    val width by androidx.compose.animation.core.animateDpAsState(
        targetValue = if (expanded) longWidth else 56.dp,
        animationSpec = if (reduceMotion) androidx.compose.animation.core.snap() else GlassMotion.swap(),
        label = if (glyph == MorphGlyph.BOLT) "runWidth" else "logWidth",
    )

    // 文字宽度先量：图标落位要靠它算「展开后整组内容居中」的左边距，不量会在动画途中跳一下。
    val measurer = androidx.compose.ui.text.rememberTextMeasurer()
    val labelDp = remember(label, measurer, density) {
        with(density) {
            measurer.measure(
                androidx.compose.ui.text.AnnotatedString(label),
                style = androidx.compose.ui.text.TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
            ).size.width.toDp()
        }
    }
    val glyphDp = if (glyph == MorphGlyph.BOLT) 17.dp else 22.dp
    val widthPx = with(density) { width.toPx() }
    val fullPx = with(density) { longWidth.toPx() }
    val circlePx = with(density) { 56.dp.toPx() }
    val glyphPx = with(density) { glyphDp.toPx() }
    val gapPx = with(density) { 8.dp.toPx() }
    val textPx = with(density) { labelDp.toPx() }
    // 形态进度直接从宽度推，不另开一条动画：弹簧越过落位时夹到 1，文字不会跟着甩出去。
    val progress = ((widthPx - circlePx) / (fullPx - circlePx).coerceAtLeast(1f)).coerceIn(0f, 1f)
    // 圆里 = 图标居中；胶囊里 = 整组（图标 + 8dp + 文字）居中。中间态线性过渡，跟着宽度走。
    val centeredLeft = (widthPx - glyphPx) / 2f
    val expandedLeft = (widthPx - (glyphPx + gapPx + textPx)) / 2f
    val iconLeft = centeredLeft + (expandedLeft - centeredLeft) * progress
    val labelLeft = iconLeft + glyphPx + gapPx
    val labelAlpha = ((progress - 0.35f) / 0.65f).coerceIn(0f, 1f)

    // 抖动：LaunchedEffect 按 tick 重放，不依赖协程作用域；减弱动态时直接不抖。
    var shakeTick by remember { mutableStateOf(0) }
    val shake = remember { androidx.compose.animation.core.Animatable(0f) }
    LaunchedEffect(shakeTick) {
        if (shakeTick == 0 || reduceMotion) return@LaunchedEffect
        shake.snapTo(0f)
        shake.animateTo(1f, tween(GlassMotion.SHAKE_MS, easing = androidx.compose.animation.core.LinearEasing))
        shake.snapTo(0f)
    }
    val shaking = shake.value > 0f
    // 抖的时候旋转的是整个节点，所以图层要留出投影空间（否则 drawBackdrop 的阴影会被硬切）。
    val container = if (shaking) Modifier.shadowSafeLayer(margin = 48.dp) {
        rotationZ = GlassMotion.shakeDegrees(shake.value)
    } else Modifier

    Box(
        Modifier
            .then(container)
            .width(width)
            .height(56.dp)
            .glassClickable(enabled = enabled, onClick = {
                // 只有「被权限挡住」的钮才拒绝：缩成圆形本身不代表不可用（日志钮圆着也要能开）。
                if (!expanded && onDenied != null) {
                    shakeTick++
                    onDenied.invoke()
                } else {
                    onClick()
                }
            })
            .drawBackdrop(
                backdrop = backdrop,
                shape = { circle },
                // 与主操作胶囊同款液态玻璃（清新不厚重）。
                effects = {
                    vibrancy()
                    blur(12.dp.toPx())
                    lens(10.dp.toPx(), 18.dp.toPx())
                },
                highlight = { Highlight.Default.copy(alpha = if (EkTheme.dark) 0.20f else 0.30f) },
                shadow = { Shadow.Default.copy(radius = 16.dp, alpha = if (EkTheme.dark) 1f else 0.85f) },
                innerShadow = null,
                onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).glassSoft) },
                onDrawFront = { glassEdge(circle) },
            ),
    ) {
        // 形状恒为胶囊（56dp 高时就是正圆）；中间态把溢出的文字裁掉，否则圆里会露半个字。
        Box(Modifier.fillMaxSize().clip(circle), contentAlignment = Alignment.CenterStart) {
            Canvas(
                Modifier
                    .size(glyphDp)
                    .offset { androidx.compose.ui.unit.IntOffset(iconLeft.roundToInt(), 0) }
            ) { drawMorphGlyph(glyph) }
            Text(
                label,
                color = paletteFor(EkTheme.mixCoarse).ink,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                modifier = Modifier
                    .offset { androidx.compose.ui.unit.IntOffset(labelLeft.roundToInt(), 0) }
                    .alpha(labelAlpha),
            )
        }
    }
}

/**
 * 缓慢流动的色带 + 三个漂移光斑。phase 走 0..1 一个循环，
 * 玻璃卡片每帧重新采样背景，所以能看出颜色在玻璃里慢慢游动。
 */
/** 伪随机：同一个 i 永远落在同一个位置，只有相位在动。 */
private fun hash01(i: Int, k: Float): Float {
    val v = kotlin.math.sin(i * k) * 43758.5453f
    return v - kotlin.math.floor(v)
}

// 水印画笔：每帧都会画，抽出复用，避免 60fps 里反复 new
private val watermarkPaint by lazy {
    android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
    color = 0x47FFFFFF
    typeface = android.graphics.Typeface.create("serif", android.graphics.Typeface.BOLD)
    textAlign = android.graphics.Paint.Align.CENTER
    letterSpacing = 0.08f
    maskFilter = android.graphics.BlurMaskFilter(15f, android.graphics.BlurMaskFilter.Blur.NORMAL)
}
}

private var vividArtDay: androidx.compose.ui.graphics.ImageBitmap? = null
private var vividArtNight: androidx.compose.ui.graphics.ImageBitmap? = null
private var vividArtKey = -1

/** 把整幅背景一次性画进位图：逐帧只剩一次纹理搬运，填充率骤降。 */
private fun vividBackdropArt(
    w: Int,
    h: Int,
    dark: Boolean,
    density: androidx.compose.ui.unit.Density,
    layoutDirection: androidx.compose.ui.unit.LayoutDirection,
): androidx.compose.ui.graphics.ImageBitmap {
    val img = androidx.compose.ui.graphics.ImageBitmap(w, h)
    val canvas = androidx.compose.ui.graphics.Canvas(img)
    androidx.compose.ui.graphics.drawscope.CanvasDrawScope().draw(
        density = density,
        layoutDirection = layoutDirection,
        canvas = canvas,
        size = androidx.compose.ui.geometry.Size(w.toFloat(), h.toFloat()),
    ) {
        drawVividBackdrop(phase = 0f, dark = dark, watermarkAlpha = 0f)
    }
    return img
}

/** 逐帧搬运烘焙好的背景：缓慢平移 + 呼吸缩放，等价于原来的漂移，但只搬一次纹理。 */
private fun DrawScope.drawVividBackdropArt(dark: Boolean, phase: Float) {
    val w = size.width.toInt().coerceAtLeast(1)
    val h = size.height.toInt().coerceAtLeast(1)
    val key = w * 31 + h
    if (vividArtKey != key) {
        vividArtDay = vividBackdropArt(w, h, false, this, layoutDirection)
        vividArtNight = vividBackdropArt(w, h, true, this, layoutDirection)
        vividArtKey = key
    }
    val art = (if (dark) vividArtNight else vividArtDay) ?: return
    val a = phase * 2f * Math.PI.toFloat()
    val dx = kotlin.math.sin(a) * size.width * 0.020f
    val dy = kotlin.math.cos(a * 0.8f) * size.height * 0.012f
    val sc = 1.05f + 0.012f * kotlin.math.sin(a * 1.3f)
    withTransform({
        scale(sc, sc, pivot = center)
        translate(dx, dy)
    }) {
        drawImage(art, filterQuality = androidx.compose.ui.graphics.FilterQuality.Low)
    }
}

internal fun DrawScope.drawVividBackdrop(
    phase: Float = 0f,
    dark: Boolean = false,
    watermarkAlpha: Float = 1f,
) {
    val t = phase * 2f * Math.PI.toFloat()

    fun blob(x: Float, y: Float, r: Float, color: Color, drift: Float, ang: Float) {
        val a = t + ang
        val cx = size.width * (x + drift * kotlin.math.cos(a))
        val cy = size.height * (y + drift * 0.7f * kotlin.math.sin(a * 0.8f))
        val radius = size.width * r * (1f + 0.06f * kotlin.math.sin(a * 1.3f))
        drawCircle(
            Brush.radialGradient(listOf(color, color.copy(alpha = 0f)), center = Offset(cx, cy), radius = radius),
            radius = radius,
            center = Offset(cx, cy),
        )
    }

    val w1 = (0.5f + 0.5f * kotlin.math.sin(t))
    val w2 = (0.5f + 0.5f * kotlin.math.sin(t + 2.1f))

    if (!dark) {
        // 白天：冬季冷色调，冰白 ↔ 雪青 ↔ 淡蓝，12 秒一轮
        val c0 = androidx.compose.ui.graphics.lerp(Color(0xFFEAF2FA), Color(0xFFDCEBF5), w1)
        val c1 = androidx.compose.ui.graphics.lerp(Color(0xFFD6E6F0), Color(0xFFE4ECF6), w2)
        val c2 = androidx.compose.ui.graphics.lerp(Color(0xFFD8E4F2), Color(0xFFD0E2EE), w1)
        drawRect(
            Brush.linearGradient(
                0f to c0, 0.5f to c1, 1f to c2,
                start = Offset(size.width * (0.1f * kotlin.math.sin(t)), 0f),
                end = Offset(size.width * (1f - 0.1f * kotlin.math.sin(t)), size.height),
            )
        )

        // 三个光斑大范围漂移，半径也跟着呼吸
        blob(0.20f, 0.15f, 0.90f, Color(0x55E8F2FF), 0.16f, 0f)
        blob(0.90f, 0.85f, 0.80f, Color(0x4DB8D8F5), 0.18f, 2.4f)
        blob(0.55f, 0.50f, 0.70f, Color(0x40C8DCF0), 0.14f, 4.4f)
    } else {
        // ---------------- 夜晚主题背景 ----------------
        // 底色：近黑的夜空，从冷蓝黑压到紫黑，随 phase 缓慢换色
        val top = androidx.compose.ui.graphics.lerp(Color(0xFF04050C), Color(0xFF080A1A), w1)
        val mid = androidx.compose.ui.graphics.lerp(Color(0xFF090C1C), Color(0xFF111026), w2)
        val bot = androidx.compose.ui.graphics.lerp(Color(0xFF171129), Color(0xFF0A0F22), w1)
        drawRect(Brush.verticalGradient(0f to top, 0.55f to mid, 1f to bot))

        // 月亮：右上角一团冷光，不画实体月牙 —— 整层要过 28f 模糊，实体会被糊掉
        blob(0.86f, 0.06f, 0.80f, Color(0x4D4A63C8), 0.04f, 0.6f)
        // 三团缓慢漂移的极光：靛蓝 / 紫 / 青
        blob(0.14f, 0.82f, 0.95f, Color(0x3D2E4FD8), 0.13f, 0f)
        blob(0.94f, 0.58f, 0.78f, Color(0x339B5BFF), 0.15f, 2.4f)
        blob(0.46f, 0.26f, 0.72f, Color(0x2A1FBFC8), 0.11f, 4.4f)

        // 星点：位置固定（三角函数当伪随机），一颗一颗错开着呼吸
        for (i in 0 until 64) {
            val fx = hash01(i, 12.9898f)
            val fy = hash01(i, 78.233f) * 0.86f
            val rr = size.width * (0.0008f + 0.0012f * hash01(i, 3.31f))
            val tw = 0.5f + 0.5f * kotlin.math.sin(t * 1.7f + i * 1.13f)
            drawCircle(
                Color.White.copy(alpha = 0.10f + 0.38f * tw),
                radius = rr,
                center = Offset(size.width * fx, size.height * fy),
            )
        }

        // 地平线：底部一层极淡的冷光，画面不悬空
        // 用整幅高度画、把零点写在 0.60 的色标上：
        // 之前用 `drawRect(brush, topLeft = 0.6h, size = 0.4h)` 时，渐变按整层高度解析，
        // 到 0.6h 处已经是 60% 的强度，被 rect 裁出一条横贯全屏的硬边 —— 就是"背景被隔断"。
        drawRect(
            Brush.verticalGradient(
                0f to Color(0x00000000),
                0.60f to Color(0x00000000),
                1f to Color(0x332B4A9E),
            )
        )
    }

}

/**
 * 单枚六瓣雪花纹理：一次性烘焙进位图，之后每帧只做平移/旋转搬运，不再逐笔重描上千条线。
 * 纹理内容（淡蓝柔光垫底 + 6 主枝 + 12 分叉）与之前逐帧绘制一致，只是提前画一次。
 */
private var snowFlakeArt: androidx.compose.ui.graphics.ImageBitmap? = null

private fun snowFlake(): androidx.compose.ui.graphics.ImageBitmap {
    snowFlakeArt?.let { return it }
    val px = 72
    val img = androidx.compose.ui.graphics.ImageBitmap(px, px)
    val canvas = androidx.compose.ui.graphics.Canvas(img)
    androidx.compose.ui.graphics.drawscope.CanvasDrawScope().draw(
        density = androidx.compose.ui.unit.Density(1f),
        layoutDirection = androidx.compose.ui.unit.LayoutDirection.Ltr,
        canvas = canvas,
        size = androidx.compose.ui.geometry.Size(px.toFloat(), px.toFloat()),
    ) {
        val c = Offset(px / 2f, px / 2f)
        val r = px * 0.30f
        // 淡蓝柔光垫底：浅色背景上把白雪花衬出来
        drawCircle(Color(0x5590B8F0).copy(alpha = 0.35f), radius = r * 1.7f, center = c)
        val sw = (r * 0.24f).coerceAtLeast(1.4f)
        for (k in 0 until 6) {
            val ang = k * Math.PI.toFloat() / 3f
            val ca = kotlin.math.cos(ang)
            val sa = kotlin.math.sin(ang)
            drawLine(Color.White, start = c, end = Offset(c.x + ca * r, c.y + sa * r), strokeWidth = sw, cap = StrokeCap.Round)
            val bx = c.x + ca * r * 0.6f
            val by = c.y + sa * r * 0.6f
            val bl = r * 0.38f
            val ba1 = ang + 0.72f
            val ba2 = ang - 0.72f
            drawLine(Color.White.copy(alpha = 0.9f), start = Offset(bx, by), end = Offset(bx + kotlin.math.cos(ba1) * bl, by + kotlin.math.sin(ba1) * bl), strokeWidth = sw * 0.78f, cap = StrokeCap.Round)
            drawLine(Color.White.copy(alpha = 0.9f), start = Offset(bx, by), end = Offset(bx + kotlin.math.cos(ba2) * bl, by + kotlin.math.sin(ba2) * bl), strokeWidth = sw * 0.78f, cap = StrokeCap.Round)
        }
    }
    snowFlakeArt = img
    return img
}

/**
 * 冬季飘雪：只搬预烘焙的雪花纹理，每帧几十次 drawImage，不再逐笔重画六瓣。
 * 位置/大小/亮度/旋转仍由 hash01 + phase 固定，只有下落相位在动；夜里随主题淡出。
 */
internal fun DrawScope.drawSnow(phase: Float, alpha: Float) {
    if (alpha <= 0.01f) return
    val flake = snowFlake()
    val t = phase * 2f * Math.PI.toFloat()
    for (i in 0 until 64) {
        val baseX = hash01(i, 12.9898f)
        val speed = 0.35f + 0.85f * hash01(i, 45.164f)
        val fy = (hash01(i, 78.233f) + phase * speed) % 1f
        if (fy < 0f) continue
        val sway = 0.022f * kotlin.math.sin(t * 1.6f + i * 0.7f)
        val fx = (baseX + sway + 1f) % 1f
        val rr = size.width * (0.0030f + 0.0030f * hash01(i, 3.31f))
        val tw = 0.55f + 0.45f * hash01(i, 9.17f)
        val cx = size.width * fx
        val cy = size.height * fy
        val a = (0.42f + 0.5f * tw) * alpha
        if (a <= 0.004f) continue
        // 纹理主干直径 = 2*r = px*0.6；放大到目标 2*rr
        val d = rr * (2f / 0.60f)
        val half = d / 2f
        val rot = t * (0.4f + hash01(i, 5.7f)) * 57.2958f + i * 57.3f
        withTransform({ rotate(degrees = rot, pivot = Offset(cx, cy)) }) {
            drawImage(
                image = flake,
                dstOffset = androidx.compose.ui.unit.IntOffset((cx - half).toInt(), (cy - half).toInt()),
                dstSize = androidx.compose.ui.unit.IntSize(d.toInt().coerceAtLeast(1), d.toInt().coerceAtLeast(1)),
                alpha = a,
                filterQuality = androidx.compose.ui.graphics.FilterQuality.Low,
            )
        }
    }
}

/**
 * 大字水印「酷安璃do」。
 *
 * 原来每帧用 Paint + BlurMaskFilter(22f) 直接 drawText —— 带毛边的字每帧重描一遍字形，
 * 白天主题里每 200 ms 背景换档就卡一下。现在把两层字**烘成一张位图**（每帧只剩一次
 * 带旋转的 drawImage），位置/角度/明暗仍由 phase 驱动，看得到的流动感一点没少。
 * 位移/旋转/明暗全部用整数倍谐波：phase 每 12s 从 1 重启回 0 时，sin/cos 值首尾相等，
 * 循环接缝处位置连续 —— 沿同一条闭合轨道走，间隙不再闪现跳位。
 */
internal fun DrawScope.drawWatermark(phase: Float, alpha: Float) {
    if (alpha <= 0.01f) return
    val t = phase * 2f * Math.PI.toFloat()
    val art = watermarkArt(size.width.toInt()) ?: return
    val wx = size.width * (0.50f + 0.07f * kotlin.math.sin(t))
    val wy = size.height * (0.40f + 0.05f * kotlin.math.cos(t))
    val wRot = -11f + 5f * kotlin.math.sin(t)
    val pulse = 0x52 + 0x26 * (0.5f + 0.5f * kotlin.math.sin(t * 2f))
    val a = (pulse / 255f * alpha).coerceIn(0f, 1f)
    if (a <= 0.004f) return
    withTransform({ rotate(degrees = wRot, pivot = Offset(wx, wy)) }) {
        drawImage(
            image = art.image,
            dstOffset = androidx.compose.ui.unit.IntOffset(
                (wx - art.anchorX).toInt(),
                (wy - art.anchorY).toInt(),
            ),
            alpha = a,
            filterQuality = androidx.compose.ui.graphics.FilterQuality.Low,
        )
    }
}

private class WatermarkArt(
    val image: androidx.compose.ui.graphics.ImageBitmap,
    val anchorX: Float,
    val anchorY: Float,
)

private var wmArtCache: WatermarkArt? = null
private var wmArtWidth = 0

/** 把两层水印字（含 22f 毛边）烘成一张 ARGB 位图，按宽度缓存。 */
private fun watermarkArt(width: Int): WatermarkArt? {
    if (width <= 0) return null
    wmArtCache?.let { if (wmArtWidth == width) return it }
    val w = width.toFloat()
    val text = "酷安璃do"
    val size1 = w * 0.34f
    val size2 = size1 * 0.62f
    val paint = watermarkPaint
    paint.textSize = size1
    val m1 = paint.measureText(text)
    val a1 = paint.fontMetrics.ascent
    val d1 = paint.fontMetrics.descent
    paint.textSize = size2
    val m2 = paint.measureText(text)
    val a2 = paint.fontMetrics.ascent
    val d2 = paint.fontMetrics.descent
    val dx2 = w * 0.05f
    val dy2 = size1 * 0.72f
    val pad = 34f
    val left = minOf(-m1 / 2f, dx2 - m2 / 2f) - pad
    val right = maxOf(m1 / 2f, dx2 + m2 / 2f) + pad
    val top = minOf(a1, dy2 + a2) - pad
    val bottom = maxOf(d1, dy2 + d2) + pad
    val bw = (right - left).toInt().coerceAtLeast(1)
    val bh = (bottom - top).toInt().coerceAtLeast(1)
    if ((bw.toLong() * bh) > 40_000_000L) return null
    val art = runCatching {
        val bmp = android.graphics.Bitmap.createBitmap(bw, bh, android.graphics.Bitmap.Config.ARGB_8888)
        val canvas = android.graphics.Canvas(bmp)
        canvas.translate(-left, -top)
        paint.textSize = size1
        paint.color = 0xFFFFFFFF.toInt()
        canvas.drawText(text, 0f, 0f, paint)
        paint.textSize = size2
        paint.color = 0xAAFFFFFF.toInt()
        canvas.drawText(text, dx2, dy2, paint)
        WatermarkArt(bmp.asImageBitmap(), -left, -top)
    }.getOrNull() ?: return null
    wmArtCache = art
    wmArtWidth = width
    return art
}


/**
 * 右上角主题开关：真玻璃 —— 直接把背景层取景进来做模糊 + 折射 + 高光，
 * 滑块是一颗同样取景的玻璃珠，太阳 / 月亮谁被选中谁点亮。
 */
/**
 * 右上角主题开关：按 bottom tabs 的样子做 —— 一条玻璃胶囊装两格，
 * 选中的那格浮起一块内嵌玻璃片（内阴影 + 高光边），太阳 / 月亮谁选中谁点亮。
 */
@Composable
private fun ThemeSwitch(backdrop: com.kyant.backdrop.Backdrop, onTheme: () -> Unit) {
    // 需求6：DawnUI Day Night —— 太阳滑到另一侧被蚀成月亮、八射线自转、星星浮现。
    val dark = EkTheme.dark
    val reduce = LocalGlassReducedMotion.current
    val t by androidx.compose.animation.core.animateFloatAsState(
        targetValue = if (dark) 1f else 0f,
        animationSpec = if (reduce) androidx.compose.animation.core.snap<Float>()
            else androidx.compose.animation.core.tween(600, easing = GlassMotion.EASE_OUT),
        label = "dawnDayNight",
    )
    // 射线匀速自转：白天可见、夜里随蚀月淡出；减弱动态时冻结。
    val spinAngle = if (reduce) 0f else {
        val spin = rememberInfiniteTransition(label = "dawnSpin")
        spin.animateFloat(0f, 360f,
            androidx.compose.animation.core.infiniteRepeatable(
                androidx.compose.animation.core.tween(8000, easing = LinearEasing)
            ), label = "dawnSpinAngle").value
    }
    val capsule = remember { com.kyant.shapes.CapsuleShape() }
    Box(
        Modifier.size(100.dp, 46.dp).glassClickable(onClick = onTheme),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(100.dp, 46.dp)) {
            val dayTrack = Color(0xFFBDBDBD)
            val nightTrack = Color(0xFF1A1A1A)
            val track = androidx.compose.ui.graphics.lerp(dayTrack, nightTrack, t)
            // 轨道：胶囊圆角 + 内阴影（inset 顶光用一圈深色描边近似）。
            drawRoundRect(
                color = track,
                cornerRadius = androidx.compose.ui.geometry.CornerRadius(size.height / 2f),
                size = size,
            )
            drawRoundRect(
                color = Color.Black.copy(alpha = 0.25f),
                cornerRadius = androidx.compose.ui.geometry.CornerRadius(size.height / 2f),
                size = size,
                style = Stroke(width = 2f),
            )

            val knobR = 18.dp.toPx()      // 直径 36px
            val knobX = 5.dp.toPx() + 54.dp.toPx() * t  // 左侧 5px → 平移 54px
            val knobY = size.height / 2f
            val knobC = Offset(knobX, knobY)

            // 星星（夜里浮现、1.6s 呼吸）：先画在轨道上、再画旋钮覆盖其上。
            val starAlpha = (t * t).coerceIn(0f, 1f)
            if (starAlpha > 0.01f) {
                val twinkle = 0.625f + 0.375f * kotlin.math.cos(spinAngle * (8000f / 1600f) * Math.PI.toFloat() / 180f)
                val starColor = Color.White.copy(alpha = starAlpha * twinkle)
                listOf(
                    Offset(size.width * 0.16f, size.height * 0.26f),
                    Offset(size.width * 0.30f, size.height * 0.62f),
                    Offset(size.width * 0.20f, size.height * 0.78f),
                ).forEach { p -> drawCircle(starColor, radius = 1.5.dp.toPx(), center = p) }
            }

            // 八条射线：白天亮、夜里随蚀月淡出，绕旋钮中心按 spinAngle 旋转。
            val rayAlpha = (1f - t).coerceIn(0f, 1f)
            if (rayAlpha > 0.01f) {
                val rayColor = Color.White.copy(alpha = rayAlpha)
                val r0 = knobR * 0.72f
                val r1 = knobR * 1.05f
                for (i in 0 until 8) {
                    val a = (spinAngle + i * 45f) * Math.PI.toFloat() / 180f
                    val cs = kotlin.math.cos(a); val sn = kotlin.math.sin(a)
                    drawLine(
                        color = rayColor,
                        start = Offset(knobC.x + cs * r0, knobC.y + sn * r0),
                        end = Offset(knobC.x + cs * r1, knobC.y + sn * r1),
                        strokeWidth = 2.dp.toPx(),
                        cap = StrokeCap.Round,
                    )
                }
            }

            // 旋钮本体：白日轮，夜里整体转 -30° 并被遮罩蚀成月牙。
            withTransform({
                rotate(degrees = -30f * t, pivot = knobC)
            }) {
                drawCircle(Color.White, radius = knobR, center = knobC)
                // 遮罩圆：scale 0→1，盖住日轮右上一块 → 剩下左下月牙。
                val maskScale = t
                if (maskScale > 0.01f) {
                    drawCircle(
                        color = nightTrack,
                        radius = knobR * 0.92f * maskScale,
                        center = Offset(knobC.x + knobR * 0.55f, knobC.y - knobR * 0.45f),
                    )
                }
            }
        }
    }
}

/** 主题开关外壳（网页 .theme）：background:var(--glass) + backdrop-filter:blur(12px) saturate(1.6) + 1px 描边 + inset 顶光。 */
@Composable
private fun Modifier.glassSwitch(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
): Modifier = this.drawBackdrop(
    backdrop = backdrop,
    shape = { shape },
    effects = {
        colorControls(saturation = 1.6f)
        blur(12.dp.toPx())
    },
    highlight = null,
    shadow = null,
    innerShadow = null,
    onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).glass) },
    onDrawFront = { glassEdge(shape) },
)

/** 选中格（网页 .theme .knob）：background:var(--glass2) + box-shadow:0 4px 12px rgba(0,0,0,.3) + inset 0 1px 0 rgba(255,255,255,.4)。 */
@Composable
private fun Modifier.glassTab(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
): Modifier = this.drawBackdrop(
    backdrop = backdrop,
    shape = { shape },
    effects = { blur(2.dp.toPx()) },
    highlight = null,
    shadow = {
        Shadow(radius = 12.dp, offset = DpOffset(0.dp, 4.dp), color = Color.Black.copy(alpha = 0.30f))
    },
    innerShadow = null,
    onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).glassSoft) },
)

/** 太阳：圆心 + 八条射线。 */
@Composable
private fun SunMark(active: Boolean, lit: Color, dim: Color) {
    // 选中态颜色 220ms 平滑点亮，读数在 Canvas 绘制阶段消费。
    val c by androidx.compose.animation.animateColorAsState(
        targetValue = if (active) lit else dim,
        animationSpec = androidx.compose.animation.core.tween(GlassMotion.STATE_MS, easing = GlassMotion.EASE_OUT),
        label = "sunMark",
    )
    Canvas(Modifier.size(17.dp)) {
        val r = size.minDimension / 2f
        val core = r * 0.44f
        drawCircle(c, core, center)
        val sw = r * 0.15f
        for (i in 0 until 8) {
            val a = (i * 45f) * (Math.PI / 180.0).toFloat()
            val cs = kotlin.math.cos(a)
            val sn = kotlin.math.sin(a)
            drawLine(
                color = c,
                start = Offset(center.x + cs * core * 1.62f, center.y + sn * core * 1.62f),
                end = Offset(center.x + cs * r * 0.96f, center.y + sn * r * 0.96f),
                strokeWidth = sw,
                cap = StrokeCap.Round,
            )
        }
    }
}

/** 月亮：圆挖掉一块，剩下的就是月牙。 */
@Composable
private fun MoonMark(active: Boolean, lit: Color, dim: Color) {
    // 选中态颜色 220ms 平滑点亮，读数在 Canvas 绘制阶段消费。
    val c by androidx.compose.animation.animateColorAsState(
        targetValue = if (active) lit else dim,
        animationSpec = androidx.compose.animation.core.tween(GlassMotion.STATE_MS, easing = GlassMotion.EASE_OUT),
        label = "moonMark",
    )
    Canvas(Modifier.size(17.dp)) {
        val d = size.minDimension
        val outer = androidx.compose.ui.geometry.Rect(
            Offset(d * 0.04f, d * 0.04f),
            Size(d * 0.92f, d * 0.92f),
        )
        val hole = androidx.compose.ui.geometry.Rect(
            Offset(d * 0.38f, d * (-0.02f)),
            Size(d * 0.92f, d * 0.92f),
        )
        val moon = androidx.compose.ui.graphics.Path().apply { addOval(outer) }
        val bite = androidx.compose.ui.graphics.Path().apply { addOval(hole) }
        val crescent = androidx.compose.ui.graphics.Path()
        crescent.op(moon, bite, androidx.compose.ui.graphics.PathOperation.Difference)
        drawPath(crescent, c)
    }
}


/**
 * 夜间动态星空：一层独立的小图层，自己慢速漂移 + 呼吸，最后整体过一道极轻的模糊，
 * 看起来是"远处在动的星"，而不是钉在壁纸上的白点。
 * 和时间相关的量都在 draw 里读，靠 derivedStateOf 量化到 1/24 秒，
 * 不触发重组，也不会把 120Hz 的帧预算吃掉。
 */
@Composable
internal fun NightStars(modifier: Modifier = Modifier, entered: Boolean = true) {
    val reducedMotion = LocalGlassReducedMotion.current
    // 减弱动态：不创建无限时钟，星空定格。
    val timeState = if (reducedMotion) null else androidx.compose.animation.core.rememberInfiniteTransition(label = "sky")
        .animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                animation = androidx.compose.animation.core.tween(
                    durationMillis = 120_000,
                    easing = androidx.compose.animation.core.LinearEasing,
                ),
                repeatMode = androidx.compose.animation.core.RepeatMode.Restart,
            ),
            label = "skyTime",
        )
    // 120 秒一轮，量化到 1/24 秒 → 24fps 的肉眼顺滑，够省。
    val tick = androidx.compose.runtime.remember(timeState) {
        androidx.compose.runtime.derivedStateOf {
            if (timeState == null) 0 else (timeState.value * 120f * 24f).toInt()
        }
    }
    Box(
        modifier
            .fillMaxSize()
            .drawBehind {
                val a = EkTheme.mix.coerceIn(0f, 1f)
                if (a < 0.015f) return@drawBehind
                // 进场期不读 tick.value（短路）→ 星空层不建立时间依赖、不随相位重绘，
                // 帧预算让给卡片浮入；进场结束后恢复原样。
                val time = if (entered && timeState != null) tick.value / 24f else 0f
                fun frac(v: Float): Float = v - kotlin.math.floor(v)

                // 银河：一条斜着的淡光带，慢慢左右晃
                val tilt = 0.16f * kotlin.math.sin(time * 0.03f)
                drawRect(
                    Brush.linearGradient(
                        0f to Color(0x00000000),
                        0.45f to Color(0xFF2B3A7A).copy(alpha = 0.10f * a),
                        0.62f to Color(0xFF4A3E8E).copy(alpha = 0.08f * a),
                        1f to Color(0x00000000),
                        start = Offset(size.width * (0.15f + tilt), 0f),
                        end = Offset(size.width * (0.75f + tilt), size.height),
                    )
                )

                // 星：大小、亮度、漂移速度各不相同，各自呼吸
                for (i in 0 until 150) {
                    val hs = hash01(i, 5.71f)
                    val hx = hash01(i, 12.9898f)
                    val hy = hash01(i, 78.233f)
                    val sp = 0.0006f + 0.0022f * hs
                    val x = frac(hx + time * sp)
                    val y = frac(hy + time * sp * 0.45f)
                    val px = size.width * x
                    val py = size.height * (0.02f + 0.94f * y)
                    val tw = 0.5f + 0.5f * kotlin.math.sin(time * (0.6f + 1.4f * hs) + i * 1.7f)
                    val core = size.width * (0.0006f + 0.0016f * hs * hs)
                    val alpha = (0.10f + 0.58f * tw) * a
                    // 外圈光晕 = 天然的"微模糊"，配上整层 2.5f 的模糊才不刺眼
                    val glow = core * 4.2f
                    // 光晕用两层实心圆代替 radialGradient：一层 150 个 shader 是切换时最大的一笔开销，
                    // 圆边交给整层 2.5f 的模糊去化开，观感差别肉眼几乎看不出。
                    if (glow > 0.5f) {
                        drawCircle(Color(0xFFC6D6FF).copy(alpha = alpha * 0.10f), glow, Offset(px, py))
                        drawCircle(Color(0xFFC6D6FF).copy(alpha = alpha * 0.14f), glow * 0.52f, Offset(px, py))
                    }
                    drawCircle(Color.White.copy(alpha = alpha), core, Offset(px, py))
                }

                // 流星：每 7 秒一颗，斜着划过去，尾巴用渐变收掉
                val mt = frac(time / 7f)
                if (mt < 0.16f) {
                    val k = mt / 0.16f
                    val sx = size.width * (0.92f - 0.55f * k)
                    val sy = size.height * (0.06f + 0.30f * k)
                    val len = size.width * 0.16f
                    val fade = (1f - k) * a
                    drawLine(
                        brush = Brush.linearGradient(
                            listOf(
                                Color.White.copy(alpha = 0.55f * fade),
                                Color(0xFF9FB6FF).copy(alpha = 0.26f * fade),
                                Color(0x00000000),
                            ),
                            start = Offset(sx, sy),
                            end = Offset(sx + len, sy - len * 0.54f),
                        ),
                        start = Offset(sx, sy),
                        end = Offset(sx + len, sy - len * 0.54f),
                        strokeWidth = maxOf(1.2f, size.width * 0.0016f),
                        cap = StrokeCap.Round,
                    )
                }
            }
            .graphicsLayer {
                renderEffect = android.graphics.RenderEffect
                    .createBlurEffect(2.5f, 2.5f, android.graphics.Shader.TileMode.CLAMP)
                    .asComposeRenderEffect()
            }
    )
}


/** 当前页面的背景图层，供底部面板取景做玻璃（由 setContent 提供）。 */
internal val LocalBackdrop =
    androidx.compose.runtime.compositionLocalOf<com.kyant.backdrop.Backdrop?> { null }

/** 只有上两个角是圆的形状：底部面板要贴死屏幕下沿，不能有下圆角。 */
internal class TopRoundedShape(private val radiusPx: Float) : com.kyant.shapes.RoundedRectangularShape {
    override fun corners(
        size: androidx.compose.ui.geometry.Size,
        layoutDirection: androidx.compose.ui.unit.LayoutDirection,
        density: androidx.compose.ui.unit.Density,
    ): com.kyant.shapes.Corners {
        val v = radiusPx.coerceAtMost(size.minDimension / 2f)
        return com.kyant.shapes.Corners(v, v, 0f, 0f)
    }

    override fun createOutline(
        size: androidx.compose.ui.geometry.Size,
        layoutDirection: androidx.compose.ui.unit.LayoutDirection,
        density: androidx.compose.ui.unit.Density,
    ): androidx.compose.ui.graphics.Outline {
        val v = radiusPx.coerceAtMost(size.minDimension / 2f)
        return androidx.compose.ui.graphics.Outline.Generic(
            Path().apply {
                addRoundRect(
                    androidx.compose.ui.geometry.RoundRect(
                        left = 0f, top = 0f, right = size.width, bottom = size.height,
                        topLeftCornerRadius = androidx.compose.ui.geometry.CornerRadius(v, v),
                        topRightCornerRadius = androidx.compose.ui.geometry.CornerRadius(v, v),
                        bottomRightCornerRadius = androidx.compose.ui.geometry.CornerRadius(0f, 0f),
                        bottomLeftCornerRadius = androidx.compose.ui.geometry.CornerRadius(0f, 0f),
                    )
                )
            }
        )
    }
}

/** 底部面板 / toast（网页 #toast）：background:var(--glass2) + backdrop-filter:blur(18px) saturate(1.6) + 1px 描边 + inset 顶光。
 * castShadow=false 时不挂投影（9.672：toast 去阴影，不再为投影留白）。 */
@Composable
internal fun Modifier.glassSheet(
    backdrop: com.kyant.backdrop.Backdrop,
    shape: com.kyant.shapes.RoundedRectangularShape,
    night: Boolean,
    static: Boolean = false,
    shadowRadius: androidx.compose.ui.unit.Dp = 30.dp,
    shadowOffsetY: androidx.compose.ui.unit.Dp = 12.dp,
    shadowAlpha: Float = 0.28f,
    castShadow: Boolean = true,
): Modifier = run {
    // 面板阴影始终带着走；static 只负责在进场变换期停掉实时采样。
    return@run this.drawBackdrop(
        backdrop = backdrop,
        shape = { shape },
        effects = {
            if (!static) {
                colorControls(saturation = 1.6f)
                blur(18.dp.toPx())
            }
        },
        highlight = null,
        shadow = if (!castShadow) {
            null
        } else {
            {
                Shadow(
                    radius = shadowRadius,
                    offset = DpOffset(0.dp, shadowOffsetY),
                    color = Color.Black.copy(alpha = shadowAlpha),
                )
            }
        },
        innerShadow = null,
        onDrawSurface = { drawRect(paletteFor(EkTheme.mixCoarse).glassSoft) },
        onDrawFront = { glassEdge(shape) },
    )
}

/** 背景层：渐变 + 半模糊 + 供 drawBackdrop 采样。首页与标定页共用。 */
@Composable
internal fun VividBackdropLayer(
    backdrop: com.kyant.backdrop.backdrops.LayerBackdrop,
    entered: Boolean = true,
) {
    val reducedMotion = LocalGlassReducedMotion.current
    // 24 秒一轮，慢到不抢注意力，但玻璃里能看出颜色在走；减弱动态时相位恒定。
    val phaseState = if (reducedMotion) null else androidx.compose.animation.core.rememberInfiniteTransition(label = "backdrop")
        .animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                animation = androidx.compose.animation.core.tween(
                    durationMillis = 12_000,
                    easing = androidx.compose.animation.core.LinearEasing,
                ),
                repeatMode = androidx.compose.animation.core.RepeatMode.Restart,
            ),
            label = "phase",
        )
    // 进场期冻结背景相位：不读 phaseState.value，背景层静止 →
    // 所有 drawBackdrop 玻璃的取景源不变，模糊可复用，卡片浮入才有帧预算。
    val phase = if (entered && phaseState != null) phaseState.value else 0f
    // 进场显现：进软件时「酷安璃do」先隐藏，卡片落定后像切换主题那样 tween(420, FastOutSlowInEasing) 淡入。
    // 进场期 alpha≈0 → drawWatermark 直接 return，不画、不参与玻璃取景，把帧预算全让给进场动画。
    val wmEnter = androidx.compose.runtime.remember { androidx.compose.animation.core.Animatable(0f) }
    androidx.compose.runtime.LaunchedEffect(entered, reducedMotion) {
        if (entered) {
            if (reducedMotion) {
                wmEnter.snapTo(1f)
            } else {
                wmEnter.animateTo(
                    targetValue = 1f,
                    animationSpec = androidx.compose.animation.core.tween(
                        durationMillis = 420,
                        easing = androidx.compose.animation.core.FastOutSlowInEasing,
                    ),
                )
            }
        }
    }
    // 背景漂移不再量化：早先为省满屏模糊把它降到 5 fps，结果漂移本身一顿一顿。
    // 现在满屏模糊已去掉，phase 直接按帧使用（draw 阶段读取，不触发重组）。
    // phase 与主题连续量都在 draw 阶段读取：只在绘制失效里重绘，
    // 不触发重组，切换动画才排得进 120Hz 的帧预算。
    // 白天底图与夜色各录一份绘制命令：只有 phase 换档（约 5 fps）时才重录，
    // 其余帧只是重放记录 —— 切换动画期间不再每帧新建十几个渐变色打着色器。
    val steadyDay = androidx.compose.runtime.remember {
        androidx.compose.runtime.derivedStateOf { EkTheme.mix < 0.02f }
    }
    val reveal = androidx.compose.runtime.remember { RevealCircle() }
    Box(
        Modifier
            .fillMaxSize()
            .layerBackdrop(backdrop)
            .drawBehind {
                val m = EkTheme.mix.coerceIn(0f, 1f)
                drawRect(androidx.compose.ui.graphics.lerp(Color.White, Color(0xFF04050C), m))
            }
    ) {
        Box(
            Modifier
                .fillMaxSize()
                .drawBehind {
                    // 水印单独一层（见下），这里只搬运烘焙好的色带与光斑
                    drawVividBackdropArt(dark = false, phase = phase)
                },
        )
        // 冬季飘雪层：逐帧绘制，白天可见、夜里随主题淡出；放在夜色揭示圆之下，切夜自动被盖住
        Box(
            Modifier
                .fillMaxSize()
                .drawBehind {
                    drawSnow(
                        phase = phase,
                        alpha = ((1f - EkTheme.mix) / 0.10f).coerceIn(0f, 1f),
                    )
                },
        )
        // 水印层：位图重放，每帧只有一次带旋转的 drawImage；夜里淡出不画
        Box(
            Modifier
                .fillMaxSize()
                .drawBehind {
                    // 进场同款淡入：alpha 乘 wmEnter；白天随主题连续淡入淡出，夜里淡出
                    drawWatermark(
                        phase = phase,
                        alpha = ((0.10f - EkTheme.mix) / 0.10f).coerceIn(0f, 1f) * wmEnter.value,
                    )
                },
        )
        Box(
            Modifier
                .fillMaxSize()
                .graphicsLayer {
                    val m = EkTheme.mix.coerceIn(0f, 1f)
                    val cx = size.width * 0.93f
                    val cy = size.height * 0.055f
                    reveal.cx = cx
                    reveal.cy = cy
                    reveal.radius = kotlin.math.hypot(
                        kotlin.math.max(cx, size.width - cx).toDouble(),
                        kotlin.math.max(cy, size.height - cy).toDouble(),
                    ).toFloat() * m
                    // 永远保持 clip=true：m = 0 时半径 0，裁成空圆什么都不画。
                    // 若在 m=0 时关掉 clip，夜色层会整屏露出来 —— 切回白天一直是黑的。
                    clip = true
                    shape = reveal
                }
                .drawBehind { drawVividBackdropArt(dark = true, phase = phase) },
        )
    }
}

/** 以右上角主题开关为圆心、半径随主题混合系数生长的揭示圆。 */
internal class RevealCircle : androidx.compose.ui.graphics.Shape {
    var cx = 0f
    var cy = 0f
    var radius = 0f

    override fun createOutline(
        size: androidx.compose.ui.geometry.Size,
        layoutDirection: androidx.compose.ui.unit.LayoutDirection,
        density: androidx.compose.ui.unit.Density,
    ): androidx.compose.ui.graphics.Outline {
        val path = Path()
        path.addOval(Rect(center = Offset(cx, cy), radius = radius.coerceAtLeast(0f)))
        return androidx.compose.ui.graphics.Outline.Generic(path)
    }
}
