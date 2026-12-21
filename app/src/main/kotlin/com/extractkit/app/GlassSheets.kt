package com.extractkit.app

import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.material3.Text
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.core.graphics.drawable.toBitmap
import androidx.compose.ui.graphics.asImageBitmap

// 面板里的颜色一律跟着全局主题走（右上角太阳/月亮切换），不再写死浅色
private val SheetInk: Color
    @Composable get() = paletteFor(EkTheme.mixCoarse).ink
private val SheetSub: Color
    @Composable get() = paletteFor(EkTheme.mixCoarse).sub
private val SheetOk: Color
    @Composable get() = paletteFor(EkTheme.mixCoarse).ok
private val SheetWarn: Color
    @Composable get() = paletteFor(EkTheme.mixCoarse).warn
private val SheetPal: EkPalette
    @Composable get() = paletteFor(EkTheme.mixCoarse)

internal val GLASS_MANAGERS = linkedMapOf(
    "com.sukisu.ultra" to "SukiSU",
    "io.milksu.manager" to "MilkSU",
    "com.milkcode" to "MilkSU",
    "me.weishu.kernelsu" to "KernelSU",
    "com.resukisu.resukisu" to "BakaSU",
    "com.ghostlock.ksu" to "GhostLock KSU",
    "org.bakasu.bakasu" to "KernelSU Next",
    // KowSU：包名 com.kowx712.supermanager；ko 内含 /data/adb/ksu/.dynamic_managers
    // 动态管理器（magic 0x4d534b44）；53361 链 9.66x 起不再走 mgrreg 写证书，改由管理器自己的 ksud late-load 注册。
    "com.kowx712.supermanager" to "KowSU",
    "dev.maplesu.manager" to "MapleSU",
    "com.rifsxd.ksunext" to "KernelSU Next (ksunext)",
    // XecPro：包内 libxeccli.so 就是改名 ksud，late-load 全套齐全
    "com.xecpro.kernel" to "XecPro",
    // SukiSU Nova：包内 libmyybwmrufk.so 是改名 ksud（与 /data/adb/ksud 同尺寸，
    // late-load/set manager appid 齐全）。名字不含任何关键字，靠 9.322 的
    // 尺寸+特征串判据识别，所以这里必须默认内置。
    "com.sukisu.nova" to "SukiSU Nova",
    // 我们自己的测试管理器（独立分支构建），同样走 EK-CORE 那条 late-load 阶梯。
    "com.kaixin.ksu" to "KaixinKSU",
)

@Composable
private fun Sheet(
    title: String,
    onClose: () -> Unit,
    scrollable: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    // 不用 ModalBottomSheet：它是独立 Dialog 窗口，建窗 + 300ms 入场动画会让点击「慢一拍」。
    // 这里直接在同一次组合里画遮罩 + 底部面板，点下去当帧就出现。
    Box(
        Modifier
            .fillMaxSize()
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
            ) { onClose() },
        contentAlignment = Alignment.BottomCenter,
    ) {
        val bd = LocalBackdrop.current
        val density = androidx.compose.ui.platform.LocalDensity.current
        val topPx = with(density) { 26.dp.toPx() }
        val sheetShape = remember(topPx) { TopRoundedShape(topPx) }
        Column(
            Modifier
                .fillMaxWidth()
                .then(
                    if (bd != null) Modifier.glassSheet(bd, sheetShape, EkTheme.dark)
                    else Modifier
                        .clip(RoundedCornerShape(topStart = 26.dp, topEnd = 26.dp))
                        .background(SheetPal.card)
                )
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                ) { /* 吃掉点击，别让遮罩把它关掉 */ }
                .padding(horizontal = 22.dp)
                .padding(top = 12.dp, bottom = 28.dp)
                .then(if (scrollable) Modifier.verticalScroll(rememberScrollState()) else Modifier),
        ) {
            Box(
                Modifier
                    .align(Alignment.CenterHorizontally)
                    .width(38.dp)
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(SheetPal.scrim),
            )
            Spacer(Modifier.height(16.dp))
            Text(title, fontSize = 20.sp, fontWeight = FontWeight.SemiBold, color = SheetInk)
            Spacer(Modifier.height(12.dp))
            content()
        }
    }
}

@Composable
private fun RowItem(
    title: String,
    sub: String?,
    accent: Color? = null,
    onClick: (() -> Unit)? = null,
    trailing: String? = null,
    enabled: Boolean = true,
) {
    val accentColor = accent ?: SheetSub
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .then(if (onClick != null && enabled) Modifier.glassClickable { onClick() } else Modifier)
            .heightIn(min = 48.dp)
            .padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 16.sp, color = SheetInk.copy(alpha = if (enabled) 1f else 0.38f))
            if (sub != null) Text(sub, fontSize = 12.5.sp, color = accentColor.copy(alpha = if (enabled) 1f else 0.38f))
        }
        if (trailing != null) Text(trailing, fontSize = 13.sp, color = accentColor.copy(alpha = if (enabled) 1f else 0.38f))
    }
}

/** 面板内文字操作：至少 48x44dp 触控区 + 统一 100/180ms 玻璃按压反馈；禁用态不响应。 */
@Composable
private fun SheetAction(label: String, color: Color, enabled: Boolean = true, onClick: () -> Unit) {
    Box(
        Modifier
            .sizeIn(minWidth = 48.dp, minHeight = 44.dp)
            .clip(RoundedCornerShape(10.dp))
            .glassClickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(label, fontSize = 13.sp, color = color.copy(alpha = if (enabled) 1f else 0.38f))
    }
}

/* ---------------- 执行链路 ---------------- */

@Composable
internal fun BackendSheet(onClose: () -> Unit) {
    val ctx = LocalContext.current
    val prefs = remember { ctx.getSharedPreferences("backend", Context.MODE_PRIVATE) }
    var useEk99491tracefs by remember { mutableStateOf(prefs.getBoolean("useEk99491tracefs", false)) }
    var useEk53361 by remember { mutableStateOf(prefs.getBoolean("useEk53361", false)) }
    var useEk99235 by remember { mutableStateOf(prefs.getBoolean("useEk99235", false)) }
    var useEk143204 by remember { mutableStateOf(prefs.getBoolean("useEk143204", false)) }
    var useEk98260 by remember { mutableStateOf(prefs.getBoolean("useEk98260", false)) }
    var useEk99490 by remember { mutableStateOf(prefs.getBoolean("useEk99490", false)) }
    var wacomMode by remember { mutableStateOf(prefs.getString("wacomMode", "tracefs") ?: "tracefs") }

    // 99491 tracefs 是默认（未选其它链时）。9.527（m21649）：99491 只保留 tracefs 一支。
    fun pick(
        wacom: Boolean = false,
        mode: String = "tracefs",
        ek: Boolean = false,
        ek99235: Boolean = false,
        ek143204: Boolean = false,
        ek98260: Boolean = false,
        ek99490: Boolean = false,
    ) {
        useEk99491tracefs = wacom
        wacomMode = mode
        useEk53361 = ek
        useEk99235 = ek99235
        useEk143204 = ek143204
        useEk98260 = ek98260
        useEk99490 = ek99490
        prefs.edit()
            .putBoolean("useEk99491tracefs", wacom)
            .putString("wacomMode", mode)
            .putBoolean("useEk53361", ek)
            .putBoolean("useEk99235", ek99235)
            .putBoolean("useEk143204", ek143204)
            .putBoolean("useEk98260", ek98260)
            .putBoolean("useEk99490", ek99490)
            .apply { if (ek99490) putString("loaderMode", "kopatch") }
            .apply()
        // instead of leaving the sheet open on top of the card it just changed.
        onClose()
    }

    Sheet("执行链路", onClose) {
        val plain = !useEk53361 && !useEk99235 && !useEk143204 && !useEk98260 && !useEk99490
        RowItem(
            "CVE-2026-53361 · 内核提权链",
            "AF_UNIX GC 越界写 · 改 cred 提权",
            if (useEk53361) SheetOk else SheetSub,
            { pick(ek = true) },
            null,
        )
        RowItem(
            "CVE-2026-99491 · tracefs 分支", "tracefs 触发 · input_dev 伪造 · 越界写 cred",
            if (plain) SheetOk else SheetSub,
            { pick(wacom = true, mode = "tracefs") },
            null,
        )
        RowItem(
            "CVE-2026-99235 · tracefs hist UAF",
            "tracefs hist 伪造事件 · 任意内核地址写 cred",
            if (useEk99235) SheetOk else SheetSub,
            { pick(ek99235 = true) },
            null,
        )
        // 第五条链：一句写它自己的原理（不套 99235 那套 selinux+cred 五写），宽度控制在一行内；
        // release 是整串匹配，表内没有的内核只能在标定页拿这颗镜像现场生成。
        RowItem(
            "CVE-2026-143204 · TCP OOO-queue UAF",
            "purge 释放父仍持指针的 skb · 32 位减法写 cred",
            if (useEk143204) SheetOk else SheetSub,
            { pick(ek143204 = true) },
            null,
        )
        RowItem(
            "CVE-2026-98260 · POSIX timer UAF",
            "POSIX timer UAF · k_itimer 伪造 cred",
            if (useEk98260) SheetOk else SheetSub,
            { pick(ek98260 = true) },
            null,
        )
        RowItem(
            "CVE-2026-99490 · Wacom worktouch",
            "Wacom worktouch UAF · 改写 cred caps",
            if (useEk99490) SheetOk else SheetSub,
            { pick(ek99490 = true) },
            null,
        )
    }
}

@Composable
internal fun LoaderSheet(onClose: () -> Unit, selected: String, onSelect: (String) -> Unit) {
    Sheet("更换装载器", onClose) {
        RowItem(
            "kopatch → finit_module",
            "ek-loader 修补 ko（符号固化 + vermagic）后直接 finit_module 装载",
            if (selected != "lateload") SheetOk else SheetSub,
            { onSelect("kopatch") },
            if (selected != "lateload") "●" else "○",
        )
        Spacer(Modifier.height(6.dp))
        RowItem(
            "ksud late-load",
            "交给根管理器自家的 ksud 动态装载 capsule",
            if (selected == "lateload") SheetOk else SheetSub,
            { onSelect("lateload") },
            if (selected == "lateload") "●" else "○",
        )
    }
}

/* ---------------- 根管理器 ---------------- */

/**
 * @param ek true = 53361 链在用：9.66x 起不再限制品牌（注册交给管理器自己的 ksud late-load），
 *           只是默认优先 Nova / SukiSU / KowSU 这几家。
 */
@Composable
internal fun ManagerSheet(onClose: () -> Unit, ek: Boolean = false) {
    val ctx = LocalContext.current
    val pm = ctx.packageManager
    val installed = remember {
        runCatching { pm.getInstalledPackages(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
    }
    val prefs = remember { ctx.getSharedPreferences("manager", Context.MODE_PRIVATE) }
    var override by remember { mutableStateOf(prefs.getString("pkg", null)) }
    val activeOverride = override

    // 0 = 已知管理器，1 = 从已安装应用里选
    val page = UiStore.view.managerPage
    val iconPx = with(androidx.compose.ui.platform.LocalDensity.current) { 36.dp.roundToPx() }
    var apps by remember { mutableStateOf<List<Pair<AppEntry, androidx.compose.ui.graphics.ImageBitmap?>>?>(null) }
    var appsIconPx by remember { mutableStateOf(0) }
    var query by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<String?>(null) }

    // APP 页的返回键先回主列表，而不是直接关掉面板
    androidx.activity.compose.BackHandler(enabled = page == 1) {
        UiStore.setManagerPage(0); pending = null; query = ""
    }
    LaunchedEffect(page, iconPx) {
        if (page == 1 && (apps == null || appsIconPx != iconPx)) {
            apps = withContext(Dispatchers.IO) {
                loadAppEntries(ctx, iconPx, null)
            }
            appsIconPx = iconPx
        }
    }

    fun save(pkg: String) {
        val info = runCatching { ctx.packageManager.getApplicationInfo(pkg, 0) }.getOrNull()
        val label = info?.let { runCatching { ctx.packageManager.getApplicationLabel(it).toString() }.getOrNull() } ?: pkg
        // 用户选谁就用谁，不再按「像不像管理器」替用户做决定
        override = pkg
        prefs.edit().putString("pkg", pkg).putBoolean("manual", true).apply()
        UiStore.toast("已设为 $label")
        UiStore.setManagerPage(0)
        pending = null
        query = ""
    }

    val present = GLASS_MANAGERS.filterKeys { it in installed }

    if (page == 0) {
        Sheet("根管理器", onClose) {
            if (ek) {
                RowItem(
                    "当前链路可选 ${present.size} 个",
                    "任何已装管理器都能选：注册交给它自己的 ksud late-load，不再看品牌",
                    SheetSub,
                )
            }
            RowItem("自动检测", if (activeOverride == null) "当前使用" else "点这里恢复", if (activeOverride == null) SheetOk else SheetSub,
                { override = null; prefs.edit().remove("pkg").remove("manual").apply(); onClose() }, null)

            present.forEach { (pkg, label) ->
                RowItem(label, pkg, if (activeOverride == pkg) SheetOk else SheetSub,
                    { override = pkg; prefs.edit().putString("pkg", pkg).putBoolean("manual", true).apply(); onClose() },
                    null)
            }

            // 选了一个不在已知表里的包，也要能看见；受限链不展示范围外的旧选择
            activeOverride?.let { pkg ->
                if (pkg !in present && pkg in installed) {
                    RowItem("手动 · ${displayName(pkg, runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrNull(), GLASS_MANAGERS)}",
                        pkg, SheetOk, null, null)
                }
            }
            if (present.isEmpty() && activeOverride == null) {
                RowItem("没有检测到已知管理器", "可以从下面「已安装应用」里手动挑一个", SheetWarn)
            }

            Spacer(Modifier.height(4.dp))
            RowItem("从已安装应用中选择…", "新品牌 / 改名包 / 隐私空间分身都能选", SheetOk,
                onClick = { UiStore.setManagerPage(1) }, trailing = "›")

        }
        return
    }

    // ---- 已安装应用页 ----
    val all = apps
    val known = GLASS_MANAGERS
    Sheet("选择应用 · ${all?.size ?: "…"}", { UiStore.setManagerPage(0); pending = null; query = "" }, scrollable = false) {
        if (all == null) {
            RowItem("正在读取应用列表…", null, SheetSub)
        } else {
            val filtered = filterApps(all.map { it.first }, query)
            androidx.compose.foundation.text.BasicTextField(
                value = query,
                onValueChange = { query = it },
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(fontSize = 14.sp, color = SheetInk),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(SheetPal.field)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                decorationBox = { inner ->
                    if (query.isEmpty()) Text("搜索名称或包名", fontSize = 14.sp, color = SheetPal.faint)
                    inner()
                },
            )
            Spacer(Modifier.height(8.dp))
            if (filtered.isEmpty()) {
                RowItem("没有匹配的应用", null, SheetWarn)
            }
            androidx.compose.foundation.lazy.LazyColumn(Modifier.heightIn(max = 400.dp)) {
                items(filtered.size) { i ->
                    val (entry, icon) = all.first { it.first.pkg == filtered[i].pkg }
                    AppRow(
                        entry = entry,
                        icon = icon,
                        selected = entry.pkg == activeOverride,
                        confirming = pending == entry.pkg,
                        onPick = { save(entry.pkg) },
                        onConfirm = { save(entry.pkg) },
                        onCancel = { pending = null },
                    )
                }
            }
        }
    }
}

@Composable
private fun AppRow(
    entry: AppEntry,
    icon: androidx.compose.ui.graphics.ImageBitmap?,
    selected: Boolean,
    confirming: Boolean,
    onPick: () -> Unit,
    onConfirm: () -> Unit,
    onCancel: () -> Unit,
) {
    Column {
        Row(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .glassClickable(onClick = onPick)
                .heightIn(min = 48.dp)
                .padding(vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (icon != null) {
                androidx.compose.foundation.Image(
                    bitmap = icon, contentDescription = null,
                    modifier = Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)),
                )
            } else {
                Box(
                    Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(SheetPal.row),
                    contentAlignment = Alignment.Center,
                ) { Text(entry.label.take(1).uppercase(), fontSize = 14.sp, color = SheetInk) }
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(entry.label, fontSize = 15.sp, color = SheetInk, maxLines = 1,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                Text(entry.pkg, fontSize = 11.5.sp, color = SheetSub, maxLines = 1,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
            }
            if (entry.isManager) Text("管理器", fontSize = 11.sp, color = SheetOk)
            if (selected) Unit
        }
        // 确认行展开 320ms、收起 240ms，均用共享 ease-out；按钮有 48x44dp 触控区与按压反馈。
        androidx.compose.animation.AnimatedVisibility(
            visible = confirming,
            enter = androidx.compose.animation.fadeIn(
                androidx.compose.animation.core.tween(GlassMotion.ENTER_MS, easing = GlassMotion.EASE_OUT),
            ) + androidx.compose.animation.expandVertically(
                androidx.compose.animation.core.tween(GlassMotion.ENTER_MS, easing = GlassMotion.EASE_OUT),
                expandFrom = Alignment.Top,
            ),
            exit = androidx.compose.animation.fadeOut(
                androidx.compose.animation.core.tween(GlassMotion.EXIT_MS, easing = GlassMotion.EASE_OUT),
            ) + androidx.compose.animation.shrinkVertically(
                androidx.compose.animation.core.tween(GlassMotion.EXIT_MS, easing = GlassMotion.EASE_OUT),
                shrinkTowards = Alignment.Top,
            ),
        ) {
            Row(
                Modifier.fillMaxWidth().padding(start = 48.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("不像根管理器，仍要指定？", fontSize = 12.sp, color = SheetWarn, modifier = Modifier.weight(1f))
                SheetAction("取消", SheetSub, onClick = onCancel)
                Spacer(Modifier.width(4.dp))
                SheetAction("确定", SheetOk, onClick = onConfirm)
            }
        }
    }
}

/** 读已安装应用（含图标位图），只在 IO 线程调用。 */
private fun loadAppEntries(
    ctx: Context,
    iconPx: Int,
    onlyPkg: String? = null,
): List<Pair<AppEntry, androidx.compose.ui.graphics.ImageBitmap?>> {
    val pm = ctx.packageManager
    val out = ArrayList<Pair<AppEntry, androidx.compose.ui.graphics.ImageBitmap?>>()
    val apps = if (onlyPkg != null) {
        listOfNotNull(runCatching { pm.getApplicationInfo(onlyPkg, 0) }.getOrNull())
    } else {
        runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
    }
    for (ai in apps) {
        val launchable = runCatching { pm.getLaunchIntentForPackage(ai.packageName) != null }.getOrDefault(false)
        val system = (ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
        if (!launchable && system) continue
        val label = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(ai.packageName)
        val entry = AppEntry(ai.packageName, label, isKnownManager(ai.packageName, GLASS_MANAGERS))
        val bmp = runCatching {
            val d = pm.getApplicationIcon(ai)
            d.toBitmap(iconPx.coerceAtLeast(1), iconPx.coerceAtLeast(1)).asImageBitmap()
        }.getOrNull()
        out.add(entry to bmp)
    }
    return out.sortedBy { it.first.label.lowercase() }
}

/* ---------------- 运行日志 ---------------- */

@Composable
internal fun LogSheet(onClose: () -> Unit, memory: List<String> = emptyList()) {
    val ctx = LocalContext.current
    val store = remember { LogStore.get(ctx) }
    // 以前这两行是在 composition 里同步跑：listFiles + 整份 readText 会把面板卡住好几秒。
    // 现在文件列表和正文都放 IO 线程，面板先出来，内容后到。
    var files by remember { mutableStateOf<List<java.io.File>>(emptyList()) }
    var diskLines by remember { mutableStateOf<List<String>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var index by remember { mutableIntStateOf(0) }

    LaunchedEffect(Unit) {
        files = withContext(Dispatchers.IO) { store.history() }
    }
    LaunchedEffect(index, files.size) {
        if (memory.isNotEmpty()) {
            loading = false
            return@LaunchedEffect
        }
        loading = true
        diskLines = withContext(Dispatchers.IO) {
            files.getOrNull(index)?.let { store.tailFrom(it) }?.lines().orEmpty()
        }
        loading = false
    }
    // 内存日志优先（不用等落盘）；LazyColumn 只排版可见的行，600 行也不会卡
    val lines: List<String> = if (memory.isNotEmpty()) memory else diskLines

    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    // （中点进度、rc=0 的命令、①③ 的扫描都丢了），只导内存环等于把诊断线索扔掉。
    val exportCurrentLog: () -> Unit = {
        val live = memory.isNotEmpty()
        val shown = files.getOrNull(index)
        val name = if (live) store.name() else (shown?.name ?: store.name())
        scope.launch {
            // 是另起的实例，file 指向「打开面板这一刻」的时间戳，那个文件还没被创建，于是边跑边导
            // 得到一个 0 B 的空文件；只有大退重开、走历史文件那条路才有内容。
            // 现在 store 与运行共用同一份（LogStore.get），整份读仍放 IO 线程；万一文件还没落盘，
            // 退回内存/屏幕那几行 —— 导出的文件永远不为空。
            val body = withContext(Dispatchers.IO) {
                if (live) store.readAll(store.file).ifBlank { memory.joinToString("\n") }
                else shown?.let { store.readAll(it) }.orEmpty().ifBlank { lines.joinToString("\n") }
            }
            val uri = withContext(Dispatchers.IO) {
                runCatching {
                    val f = java.io.File(ctx.filesDir, name)
                    f.writeText(body)
                    androidx.core.content.FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f)
                }.getOrNull()
            }
            if (uri != null) {
                runCatching {
                    ctx.startActivity(
                        android.content.Intent.createChooser(
                            android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(android.content.Intent.EXTRA_SUBJECT, name)
                                putExtra(android.content.Intent.EXTRA_STREAM, uri)
                                putExtra(android.content.Intent.EXTRA_TEXT, name)
                                addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            },
                            "导出日志",
                        )
                    )
                }
            }
        }
    }
    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) listState.animateScrollToItem(lines.size - 1)
    }

    Sheet("运行日志 · ${if (files.isEmpty()) "0" else index + 1}/${files.size}", onClose) {
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            SheetAction("‹ 上一条", SheetOk, enabled = index > 0) { index-- }
            SheetAction("下一条 ›", SheetOk, enabled = index < files.size - 1) { index++ }
            SheetAction("导出", SheetOk, enabled = lines.isNotEmpty()) { exportCurrentLog() }
            Spacer(Modifier.width(6.dp))
            // 文件名靠右且可省略，极窄屏不会挤出按钮。
            Text(
                files.getOrNull(index)?.name ?: "", fontSize = 11.sp, color = SheetSub,
                modifier = Modifier.weight(1f), maxLines = 1,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                textAlign = androidx.compose.ui.text.style.TextAlign.End,
            )
        }
        Spacer(Modifier.height(8.dp))
        if (lines.isEmpty()) {
            Text(if (loading) "读取中…" else "还没有日志", fontSize = 11.5.sp, color = SheetPal.code)
        } else {
            androidx.compose.foundation.lazy.LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 380.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(SheetPal.codeBg)
                    .padding(12.dp),
            ) {
                items(lines.size) { i ->
                    Text(
                        lines[i],
                        fontSize = 11.5.sp,
                        color = SheetPal.code,
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                    )
                }
            }
        }
    }
}

/* ---------------- 支持开发 ---------------- */

@Composable
internal fun SupportSheet(onClose: () -> Unit) {
    val ctx = LocalContext.current
    Sheet("支持开发", onClose) {
        Spacer(Modifier.height(6.dp))
        androidx.compose.foundation.Image(
            painter = androidx.compose.ui.res.painterResource(R.drawable.donate_qr),
            contentDescription = "赞赏码",
            modifier = Modifier
                .fillMaxWidth()
                .height(280.dp)
                .glassClickable(
                    onClick = {},
                    onLongClick = { saveQrToGallery(ctx) },
                ),
            contentScale = androidx.compose.ui.layout.ContentScale.Fit,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            "长按图片保存到相册",
            fontSize = 12.5.sp,
            color = SheetSub,
            modifier = Modifier.fillMaxWidth(),
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
    }
}

/** 长按赞赏码 → 存到相册（Pictures/ExtractKit）。 */
private fun saveQrToGallery(ctx: android.content.Context) {
    var uri: android.net.Uri? = null
    runCatching {
        val bmp = android.graphics.BitmapFactory.decodeResource(ctx.resources, R.drawable.donate_qr)
            ?: error("decode failed")
        try {
            val values = android.content.ContentValues().apply {
                put(android.provider.MediaStore.Images.Media.DISPLAY_NAME, "extractkit-donate-${System.currentTimeMillis()}.png")
                put(android.provider.MediaStore.Images.Media.MIME_TYPE, "image/png")
                put(android.provider.MediaStore.Images.Media.RELATIVE_PATH,
                    android.os.Environment.DIRECTORY_PICTURES + "/ExtractKit")
                put(android.provider.MediaStore.Images.Media.IS_PENDING, 1)
            }
            uri = ctx.contentResolver.insert(
                android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values
            ) ?: error("insert failed")
            val ok = ctx.contentResolver.openOutputStream(uri)?.use { out ->
                bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out)
            } ?: false
            if (!ok) error("compress failed")
            val done = android.content.ContentValues().apply {
                put(android.provider.MediaStore.Images.Media.IS_PENDING, 0)
            }
            ctx.contentResolver.update(uri, done, null, null)
            uri = null
            UiStore.toast("已保存到相册 · Pictures/ExtractKit")
        } finally {
            bmp.recycle()
        }
    }.onFailure {
        val pending = uri
        if (pending != null) {
            runCatching { ctx.contentResolver.delete(pending, null, null) }
        }
        UiStore.toast("保存失败：${it.message}")
    }
}

/* ---------------- 已适配内核 ---------------- */

/** D:/boot 全部 boot 逐镜像逆向清单（证据见 docs/m6-boot-adaptation.md）；98260/99490 内置表按此渲染，不再只列三台 6.1.157。 */
private val M6_BOOT_KERNELS = listOf(
    // 5.15（98260 可现算；99490 布局未放行）
    "5.15.194-android13-8-gd1cdcc28f0f7",
    "5.15.197-g6cd3806ca286-dirty",
    // 6.1.128
    "6.1.128-android14-11-g52c266270871",
    "6.1.128-android14-11-gdb3dc12cc397",
    // 6.1.157（geea 漏洞已修，98260 禁火；g84/g7db 为随包 profile）
    "6.1.157-android14-11-g08de1e2b38ba",
    "6.1.157-android14-11-g17aaa32c57d4",
    "6.1.157-android14-11-g2646292297b1",
    "6.1.157-android14-11-g3306a328b7be",
    "6.1.157-android14-11-g84ffa64b710b",
    "6.1.157-android14-11-g7db56fb8f741",
    "6.1.157-android14-11-g8ad5c88ab453",
    "6.1.157-android14-11-gaaa383620ebf",
    "6.1.157-android14-11-gce4c681b9fb2",
    "6.1.157-android14-11-gce4e205aeafb",
    "6.1.157-android14-11-maybe-dirty",
    "6.1.157-android14-11-geea2a15bc40e",
    // 6.6
    "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
    "6.6.30-android15-8-ge59d9bc7b81b-4k",
    "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k",
    "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
    "6.6.118-android15-8-ga812a1946391-abogki576098434-4k",
    "6.6.118-android15-8-gf17133276a57-abogki518694926-4k",
    "6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
    "6.6.118-android15-8-g893e848657cc-4k",
    "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
    // 6.12
    "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
    "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k",
    "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
    "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
    "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
)

@Composable
internal fun KernelSheet(
    wacom: Boolean = false,
    ek: Boolean = false,
    ek99235: Boolean = false,
    ek143204: Boolean = false,
    ek98260: Boolean = false,
    ek99490: Boolean = false,
    onClose: () -> Unit,
) {
    val ctx = LocalContext.current
    val cur = remember { System.getProperty("os.version").orEmpty() }
    val title = when {
        ek99490 -> "CVE-2026-99490 内置内核表"
        ek98260 -> "CVE-2026-98260 内置内核表"
        ek143204 -> "CVE-2026-143204 内置内核表"
        ek99235 -> "CVE-2026-99235 内置内核表"
        ek -> "CVE-2026-53361 内置内核表"
        wacom -> "CVE-2026-99491 内置内核表"
        else -> "内置内核表"
    }
    Sheet(title, onClose) {
        RowItem("当前内核", cur, SheetInk)
        Spacer(Modifier.height(6.dp))
        when {
            // EK-143204：唯一不认前缀/KMI 的一张表 —— upstream 用 strcmp 整串比对 uname -r
            ek143204 -> {
                val hitRel = Ek143204Table.forRelease(cur)?.release
                Ek143204Table.ENTRIES.forEach { ent ->
                    val rel = Ek143204Table.pretty(ent)
                    val cut = rel.indexOf("-android")
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    val hit = ent.release == hitRel
                    RowItem(
                        ver, rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 本机" else null,
                    )
                }
                if (hitRel == null) {
                    RowItem(
                        "当前内核不在 143204 表内",
                        "这份 profile 无法在现场生成：需要该镜像的 kallsyms + BTF",
                        SheetSub,
                    )
                }
            }
            // EK-99235：tracefs hist UAF，按 build token 精确匹配（与 53361 各自一张表）
            ek99235 -> {
                val hitTok = Ek99235Table.forKernel(cur)?.token
                Ek99235Table.ENTRIES.forEach { ent ->
                    val rel = Ek99235Table.pretty(ent)
                    val cut = rel.indexOf("-android")
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    val hit = ent.token == hitTok
                    RowItem(
                        ver, rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 本机" else null,
                    )
                }
                if (hitTok == null) {
                    RowItem(
                        "当前内核不在 99235 表内",
                        "暂无 per-build profile",
                        SheetSub,
                    )
                }
            }
            // EK-53361：per-build profile，按 build token（g + 12 位十六进制）精确匹配
            ek -> {
                val hitTok = Ek53361Table.forKernel(cur)?.token
                // 表里只留「这条是不是本机内核」，不再报 bindko / 实测这类过程判据。
                Ek53361Table.ENTRIES.forEach { ent ->
                    val rel = Ek53361Table.pretty(ent)
                    val cut = rel.indexOf("-android")
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    val hit = ent.token == hitTok
                    RowItem(
                        ver,
                        rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 本机" else null,
                    )
                }
                if (hitTok == null) {
                    val kmi = Ek53361Table.kmiOf(cur)
                    val calibrated = runCatching { EkSymsStore.textFor(ctx, cur) }.getOrNull() != null
                    val tpl = Ek53361Gen.templateKey(kmi)
                    if (calibrated && tpl != null) {
                        RowItem(
                            "当前内核不在 53361 表内",
                            "已标定 · 用本机符号表现场生成 profile",
                            SheetOk,
                        )
                    } else {
                        RowItem(
                            "当前内核不在 53361 表内",
                            "不在 53361 表内",
                            SheetSub,
                        )
                    }
                }
            }
            // EK-M6（98260/99490）：逐镜像名单来自 D:/boot 逆向（docs/m6-boot-adaptation.md），
            // 不再只列三台 6.1.157；可适配/可现算状态见 M6Calib，命中本机才亮「★ 本机」。
            ek98260 || ek99490 -> {
                val mk = if (ek99490) ChainKind.EK99490 else ChainKind.EK98260
                M6_BOOT_KERNELS.forEach { rel ->
                    val hit = cur == rel && M6Runner.profileFor(mk, rel) != null
                    val cut = rel.indexOf("-android")
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    val fixed = ek98260 && M6Calib.is98260Fixed(rel)
                    val canRun = if (ek99490) M6Calib.adaptable99490(rel) else M6Calib.adaptableKernel(rel)
                    val trailing = when {
                        hit -> "★ 本机"
                        fixed -> "漏洞已修复"
                        canRun -> "可动态生成"
                        else -> "需 kallsyms 完备"
                    }
                    RowItem(
                        ver, rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = trailing,
                    )
                }
                if (M6_BOOT_KERNELS.none { it == cur }) {
                    RowItem(
                        "当前内核不在内置表",
                        "有完整 kallsyms 时可现场生成 profile",
                        SheetSub,
                    )
                }
            }
            // EK-W1：wacom UAF 链，常量按 build 编死，名单外一律拒跑
            wacom -> {
                RowItem("CVE-2026-99491 · wacom UAF", "内置标定表", SheetSub)
                // those first; anything not in here still has to be calibrated by hand.
                WacomBuiltin.ENTRIES.forEach { e ->
                    val hit = RelMatch.same(e.release, cur)
                    val cut = e.release.indexOf('-')
                    val ver = if (cut > 0) e.release.substring(0, cut) else e.release
                    val rest = if (cut > 0) e.release.substring(cut + 1) else ""
                    RowItem(
                        ver, rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 本机可跑" else "已内置",
                    )
                }
                WacomCalibStore.entries(ctx).forEach { rel ->
                    val hit = RelMatch.same(rel, cur)
                    val cut = rel.indexOf('-')
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    RowItem(
                        ver, rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 本机标定" else "本机标定",
                    )
                }
                val leftOver = WacomCalibrated.RELEASES.filter { p ->
                    WacomBuiltin.ENTRIES.none { it.release.startsWith(p) }
                }
                leftOver.sorted().forEach { rel ->
                    val cut = rel.indexOf('-')
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    RowItem(ver, rest, SheetSub, trailing = "需标定")
                }
            }
            // EK-CORE：内置内核逐条列出（9.517 修 m20050：列表没跟着标题换）
            else -> {
                val famNow = ReleaseMatrix.familyOf(cur)
                val byFam = ConfigGen.PROFILES.groupBy { ReleaseMatrix.familyOf(it.release) ?: "其他" }
                (ReleaseMatrix.FAMILIES + "其他").forEach { fam ->
                    val items = byFam[fam] ?: return@forEach
                    RowItem("family " + fam, items.size.toString() + " 条内置内核", SheetSub)
                    items.forEach { p ->
                        val hit = ConfigGen.sameKernel(p.release, cur)
                        RowItem(
                            ConfigGen.prettyRelease(p.release),
                            p.name,
                            if (hit) SheetOk else SheetSub,
                            trailing = if (hit) "★ 本机" else "已内置",
                        )
                    }
                }
                if (famNow == null) {
                    RowItem("当前内核不在内置分组", "表外内核 · 标定后可用本机内核表", SheetSub)
                }
            }
        }
    }
}
