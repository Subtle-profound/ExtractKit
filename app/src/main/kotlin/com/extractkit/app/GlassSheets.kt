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
    // 9.493: 实测 BakaSU v4.2.0-rc3 的包名就是 com.resukisu.resukisu（ResetSU 系派生）
    "com.resukisu.resukisu" to "BakaSU",
    "com.ghostlock.ksu" to "GhostLock KSU",
    "org.bakasu.bakasu" to "KernelSU Next",
    // KowSU：包名 com.kowx712.supermanager；ko 内含 /data/adb/ksu/.dynamic_managers
    // 动态管理器（magic 0x4d534b44），53361 链的 mgrreg 注册路径与 Nova 同构。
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
private fun RowItem(title: String, sub: String?, accent: Color? = null, onClick: (() -> Unit)? = null, trailing: String? = null) {
    val accentColor = accent ?: SheetSub
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .then(if (onClick != null) Modifier.glassClickable { onClick() } else Modifier)
            .heightIn(min = 48.dp)
            .padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 16.sp, color = SheetInk)
            if (sub != null) Text(sub, fontSize = 12.5.sp, color = accentColor)
        }
        if (trailing != null) Text(trailing, fontSize = 13.sp, color = accentColor)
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
    var useCALIB by remember { mutableStateOf(prefs.getBoolean("useCALIB", false)) }
    var useEk99491tracefs by remember { mutableStateOf(prefs.getBoolean("useEk99491tracefs", false)) }
    var useEk53361 by remember { mutableStateOf(prefs.getBoolean("useEk53361", false)) }
    var useEk99235 by remember { mutableStateOf(prefs.getBoolean("useEk99235", false)) }
    var wacomMode by remember { mutableStateOf(prefs.getString("wacomMode", "tracefs") ?: "tracefs") }
    // 该分支固定禁用：不把旧 prefs 残留当作可选中状态；任一次 pick 都会把它写回 false。
    var useEk99491TracefsRaw by remember { mutableStateOf(false) }
    var useEk98937 by remember { mutableStateOf(prefs.getBoolean("useEk98937", false)) }

    // 9.328：默认那条 98260 posix timer 链保留。9.527（m21649）：99491 只保留 tracefs 一支，
    // real_cred / no-tracefs 两支已整支删除（面板、标签、执行参数三处同步）。
    fun pick(
        cCALIB: Boolean,
        wacom: Boolean = false,
        mode: String = "tracefs",
        ek: Boolean = false,
        ek99235: Boolean = false,
        ek99491TracefsRaw: Boolean = false,
        ek98937: Boolean = false,
    ) {
        useCALIB = cCALIB
        useEk99491tracefs = wacom
        wacomMode = mode
        useEk53361 = ek
        useEk99235 = ek99235
        useEk99491TracefsRaw = ek99491TracefsRaw
        useEk98937 = ek98937
        prefs.edit()
            .putBoolean("useCALIB", cCALIB)
            .putBoolean("useEk99491tracefs", wacom)
            .putString("wacomMode", mode)
            .putBoolean("useEk53361", ek)
            .putBoolean("useEk99235", ek99235)
            .putBoolean("useEk99491TracefsRaw", ek99491TracefsRaw)
            .putBoolean("useEk98937", ek98937)
            .apply()
        // 9.354: a picked chain is a finished interaction -- go back to the main page
        // instead of leaving the sheet open on top of the card it just changed.
        onClose()
    }

    Sheet("执行链路", onClose) {
        val plain = !useCALIB && !useEk99491tracefs && !useEk53361 && !useEk99235 && !useEk99491TracefsRaw && !useEk98937
        RowItem(
            "CVE-2026-98260 · posix timer UAF", "自带 payload",
            if (plain) SheetOk else SheetSub, { pick(false) },
            null,
        )
        RowItem(
            "CVE-2026-98937 · GhostLock 自适应引擎",
            "标定符号生成计划 · 原生 root → KSU 模块装载",
            if (useEk98937) SheetOk else SheetSub,
            { pick(false, ek98937 = true) },
            null,
        )
        RowItem(
            "CVE-2026-98937 · perf 标定",
            "自有标定 → 98937 注入（CVE-2026-98260 判据）",
            if (useCALIB) SheetOk else SheetSub,
            { pick(true) },
            null,
        )
        RowItem(
            "CVE-2026-53361 · 内核提权链",
            "环境闸门 → 泄漏 cred → 写权限 → uid0 → 装模块",
            if (useEk53361) SheetOk else SheetSub,
            { pick(false, ek = true) },
            null,
        )
        RowItem(
            "CVE-2026-99491 · tracefs 分支", "tracepoint 泄 cred · 需 tracefs 可用",
            if (useEk99491tracefs) SheetOk else SheetSub,
            { pick(false, wacom = true, mode = "tracefs") },
            null,
        )
        RowItem(
            "CVE-2026-99235 · tracefs hist UAF",
            "hist field_var UAF · selinux+cred 五写 · 需 tracefs 可用",
            if (useEk99235) SheetOk else SheetSub,
            { pick(false, ek99235 = true) },
            null,
        )
        RowItem(
            "CVE-2026-99491 · tracefs raw 分支", "结构上不受支持 · 9.624 起固定禁用（fail-closed）",
            SheetSub, null,
            null,
        )
    }
}

/* ---------------- 根管理器 ---------------- */

/**
 * @param ek true = 53361 链在用：只列「装活即接管」的那几家（Nova / SukiSU / KowSU），
 *           其余品牌即使装了也不列 —— 选了也认不了，等于给用户挖坑。
 * @param raw true = 99491 tracefs raw 链在用：只认官方 KernelSU 管理器，
 *            自动选择、已安装列表和搜索都只看它，不沿用其它链的手动包名。
 */
@Composable
internal fun ManagerSheet(onClose: () -> Unit, ek: Boolean = false, raw: Boolean = false, ksu: Boolean = false) {
    val ctx = LocalContext.current
    val pm = ctx.packageManager
    val installed = remember {
        runCatching { pm.getInstalledPackages(0).map { it.packageName }.toSet() }.getOrDefault(emptySet())
    }
    val prefs = remember { ctx.getSharedPreferences("manager", Context.MODE_PRIVATE) }
    var override by remember { mutableStateOf(prefs.getString("pkg", null)) }
    // 其它链留下或 raw 链打开前留下的手动选择不算本链的选择；保留原偏好，切回其它链仍可用。
    val activeOverride = if (raw || ksu) override?.takeIf { it == ManagerChooser.TRACEFSRAW_MANAGER } else override

    // 0 = 已知管理器，1 = 从已安装应用里选
    // 9.600: 分页归 ui-rust 持有 —— 关面板 / 切 tab 都不丢，重开还是同一页
    val page = UiStore.view.managerPage
    val iconPx = with(androidx.compose.ui.platform.LocalDensity.current) { 36.dp.roundToPx() }
    var apps by remember { mutableStateOf<List<Pair<AppEntry, androidx.compose.ui.graphics.ImageBitmap?>>?>(null) }
    var appsIconPx by remember { mutableStateOf(0) }
    var appsRaw by remember { mutableStateOf<Boolean?>(null) }
    var query by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<String?>(null) }

    // 9.492: 每个已装管理器能不能被内核认 —— 只看它 APK 里有没有可注册的 v2 证书
    var certs by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    LaunchedEffect(installed) {
        certs = withContext(Dispatchers.IO) {
            GLASS_MANAGERS.keys.filter { it in installed }.associateWith { pkg ->
                val ap = runCatching { pm.getApplicationInfo(pkg, 0).sourceDir }.getOrNull()
                if (ap == null) "包路径读不出 · 内核不会认" else ManagerCert.describe(java.io.File(ap))
            }
        }
    }

    // APP 页的返回键先回主列表，而不是直接关掉面板
    androidx.activity.compose.BackHandler(enabled = page == 1) {
        UiStore.setManagerPage(0); pending = null; query = ""
    }
    LaunchedEffect(page, iconPx, raw, ksu) {
        if (page == 1 && (apps == null || appsIconPx != iconPx || appsRaw != raw)) {
            apps = withContext(Dispatchers.IO) {
                loadAppEntries(ctx, iconPx, if (raw || ksu) ManagerChooser.TRACEFSRAW_MANAGER else null)
            }
            appsIconPx = iconPx
            appsRaw = raw
        }
    }

    fun save(pkg: String) {
        // raw 链只装官方 KernelSU 的 ksud，管理器也必须是同一个官方包。
        if (raw && pkg != ManagerChooser.TRACEFSRAW_MANAGER) {
            UiStore.toast("99491 raw 链只支持官方 KernelSU 管理器")
            return
        }
        if (ksu && pkg != ManagerChooser.TRACEFSRAW_MANAGER) {
            UiStore.toast("98937 链只支持官方 KernelSU 管理器")
            return
        }
        // 53361 链只有内置动态管理器的那几家能被内核认下，选别的等于白装
        if (ek && pkg !in ManagerChooser.EK53361_MANAGERS) {
            UiStore.toast("53361 链只支持 SukiSU Nova / SukiSU / KowSU")
            return
        }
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

    // raw 链只列官方 KernelSU；53361 链只列能被内核认下的那几家；其余链路保持全表
    val allow = when {
        raw || ksu -> setOf(ManagerChooser.TRACEFSRAW_MANAGER)
        ek -> ManagerChooser.EK53361_MANAGERS.toSet()
        else -> null
    }
    val present = GLASS_MANAGERS.filterKeys { it in installed && (allow == null || it in allow) }

    if (page == 0) {
        Sheet("根管理器", onClose) {
            if (raw) {
                RowItem(
                    "当前链路仅支持 KernelSU 管理器",
                    "只使用官方 KernelSU",
                    SheetSub,
                )
            } else if (ksu) {
                RowItem(
                    "当前链路仅支持 KernelSU 管理器",
                    "只装载官方 KernelSU",
                    SheetSub,
                )
            } else if (ek) {
                RowItem(
                    "当前链路可选 ${present.size} 个",
                    "Nova / SukiSU / KowSU：ko 自带动态管理器，装活即接管；其余品牌认不了",
                    SheetSub,
                )
            }
            RowItem("自动检测", if (activeOverride == null) "当前使用" else "点这里恢复", if (activeOverride == null) SheetOk else SheetSub,
                { override = null; prefs.edit().remove("pkg").remove("manual").apply(); onClose() }, null)

            present.forEach { (pkg, label) ->
                RowItem(label, pkg + " · " + (certs[pkg] ?: "证书检查中…"), if (activeOverride == pkg) SheetOk else SheetSub,
                    { override = pkg; prefs.edit().putString("pkg", pkg).putBoolean("manual", true).apply(); onClose() },
                    null)
            }

            // 选了一个不在已知表里的包，也要能看见；受限链不展示范围外的旧选择
            activeOverride?.let { pkg ->
                if (pkg !in present && pkg in installed && !ek && !raw && !ksu) {
                    RowItem("手动 · ${displayName(pkg, runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrNull(), GLASS_MANAGERS)}",
                        pkg, SheetOk, null, null)
                }
            }
            if (present.isEmpty() && activeOverride == null) {
                if (raw || ksu) RowItem("未检测到 KernelSU 管理器", "请先安装官方 KernelSU 管理器", SheetWarn)
                else RowItem("没有检测到已知管理器", "可以从下面「已安装应用」里手动挑一个", SheetWarn)
            }

            if (!raw || present.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                RowItem("从已安装应用中选择…", if (raw || ksu) "仅显示 KernelSU 管理器" else "新品牌 / 改名包 / 隐私空间分身都能选", SheetOk,
                    onClick = { UiStore.setManagerPage(1) }, trailing = "›")
            }

        }
        return
    }

    // ---- 已安装应用页 ----
    val all = apps?.takeIf { appsRaw == raw }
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
                    if (query.isEmpty()) Text(if (raw) "搜索 KernelSU 管理器" else "搜索名称或包名", fontSize = 14.sp, color = SheetPal.faint)
                    inner()
                },
            )
            Spacer(Modifier.height(8.dp))
            if (filtered.isEmpty()) {
                RowItem(
                    if (raw) "没有匹配的 KernelSU 管理器" else "没有匹配的应用",
                    if (raw) "此链路只支持官方 KernelSU 管理器" else null,
                    SheetWarn,
                )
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
    val store = remember { LogStore(ctx) }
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
    // 9.589：导出当前这份日志 —— 把屏幕上显示的行落成文件，弹系统分享面板发出去。
    val exportCurrentLog: () -> Unit = {
        val name = files.getOrNull(index)?.name ?: "extractkit-run.log"
        val body = lines.joinToString("\n")
        scope.launch {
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

@Composable
internal fun KernelSheet(
    cCALIB: Boolean,
    wacom: Boolean = false,
    ek: Boolean = false,
    ek99235: Boolean = false,
    ek99491TracefsRaw: Boolean = false,
    ek98937: Boolean = false,
    onClose: () -> Unit,
) {
    val ctx = LocalContext.current
    val cur = remember { System.getProperty("os.version").orEmpty() }
    val builtin = remember { ConfigGen.PROFILES.map { it.release to it.name } }
    val local = remember { ProfileStore.loadAll(ctx).map { it.release to "本机 / 导入" } }
    val title = when {
        ek98937 -> "CVE-2026-98937 · GhostLock 内置内核表"
        ek99235 -> "CVE-2026-99235 内置内核表"
        ek99491TracefsRaw -> "CVE-2026-99491 · tracefs raw 内置内核表"
        ek -> "CVE-2026-53361 内置内核表"
        wacom -> "CVE-2026-99491 内置内核表"
        cCALIB -> "本机内核表"
        else -> "内置内核表"
    }
    Sheet(title, onClose) {
        RowItem("当前内核", cur, SheetInk)
        Spacer(Modifier.height(6.dp))
        when {
            // GhostLock：独立引擎，表里列的是适配内核（boot 镜像提取的 release），不是 payload 文件名
            ek98937 -> {
                Ek98937.KERNELS.forEach { rel ->
                    val cut = rel.indexOf('-')
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    val hit = rel == cur
                    val hasLkm = Ek98937.lkmAsset(rel) != null
                    RowItem(
                        ver,
                        rest,
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 本机" else if (hasLkm) "已内置" else "需模块",
                    )
                }
            }
            // tracefs raw 独立链路有自己独立的内置表，不复用 98260 主链表
            ek99491TracefsRaw -> {
                val hit = Ek99491TracefsRaw.forKernel(cur)
                Ek99491TracefsRaw.ENTRIES.forEach { rel ->
                    val cut = rel.indexOf("-android")
                    val ver = if (cut > 0) rel.substring(0, cut) else rel
                    val rest = if (cut > 0) rel.substring(cut + 1) else ""
                    val isHit = hit == rel
                    RowItem(ver, rest, if (isHit) SheetOk else SheetSub, trailing = if (isHit) "★ 本机" else "已内置")
                }
                if (hit == null) RowItem("当前 raw 符号状态", Ek99491Symbols.label(Ek99491Symbols.plan(ctx, cur)), SheetSub)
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
                // 9.499（用户 m16299「bindko 0缺也不要 实测全链 也不要 只提示本机内核 标明本机」）：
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
                    // 9.503：表外内核不再一刀切拒跑 —— 本机标定过、KMI 有模板就现场生成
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
            // EK-W1：wacom UAF 链，常量按 build 编死，名单外一律拒跑
            wacom -> {
                RowItem("CVE-2026-99491 · wacom UAF", "内置标定表", SheetSub)
                // 9.354: the built-in table ships one full profile per release, so list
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
            // EK-CALIB：要本机内核表（本机标定 / 内置 profile）
            cCALIB -> {
                builtin.forEach { (rel, name) ->
                    val hit = ConfigGen.sameKernel(rel, cur)
                    RowItem(
                        name,
                        ConfigGen.prettyRelease(rel),
                        if (hit) SheetOk else SheetSub,
                        trailing = if (hit) "★ 已内置" else "已内置",
                    )
                }
                local.forEach { (rel, name) ->
                    val hit = rel.take(24).let { cur.startsWith(it) }
                    RowItem(name, ConfigGen.prettyRelease(rel), if (hit) SheetOk else SheetSub, trailing = "本机")
                }
                if (builtin.isEmpty() && local.isEmpty()) {
                    RowItem("没有可用内核表", "先去「标定」导入本机固件包", SheetSub)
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
