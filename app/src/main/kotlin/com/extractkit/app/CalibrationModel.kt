package com.extractkit.app

import android.app.Application
import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream

/** 十六进制输入：空 / 非法都回退到 fallback（与旧版 num(EditText) 行为一致）。 */
/** 日志环形缓冲：超过 [max] 行就丢最旧的（纯函数，便于单测）。 */
internal fun ringAppend(lines: MutableList<String>, line: String, max: Int) {
    lines.add(line)
    while (lines.size > max) lines.removeAt(0)
}

/** 批量日志环形写入：一次 addAll + 一次截断，避免逐行 snapshot 写导致主线程掉帧。 */
internal fun ringAppendAll(lines: MutableList<String>, newLines: Sequence<String>, max: Int) {
    lines.addAll(newLines)
    while (lines.size > max) lines.removeAt(0)
}

/** 组 profile 的纯函数部分：不碰 Android，方便单测。 */
internal fun assembleProfile(
    release: String,
    syms: Map<String, Long>,
    off: Offsets,
    measured: ConfigGen.Measured,
    timerAbs: Long?,
    credAbs: Long?,
    timerFallback: Int,
): ConfigGen.Profile {
    val rel = if (release == "?" || release.isBlank()) ConfigGen.Baseline.release else release
    val need = ConfigGen.REQUIRED_SYMBOLS.mapNotNull { n -> syms[n]?.let { n to it } }.toMap()
    return ConfigGen.Profile(
        name = rel.take(48),
        prefix = rel,
        release = rel,
        symbols = need,
        offsets = off,
        measured = measured,
        timerLink = timerAbs ?: ((syms["do_timer_create"] ?: 0L) + timerFallback),
        credLink = credAbs ?: 0L,
        schedAnchors = ConfigGen.schedAnchorsFor(syms),
    )
}

internal fun parseHex(raw: String?, fallback: Int): Int {
    val text = raw?.trim().orEmpty()
    if (text.isEmpty()) return fallback
    return text.removePrefix("0x").removePrefix("0X").toIntOrNull(16) ?: fallback
}

/** 六条可用链的固定展示名（纯 CVE 编号）：标定结果 chainRows 与空态 UI 共用。 */
internal val CHAIN_NAMES = listOf(
    "CVE-2026-53361", "CVE-2026-99491", "CVE-2026-99235",
    "CVE-2026-143204", "CVE-2026-98260", "CVE-2026-97935",
)

/** 标定页对每条链只展示两种统一结论；失败细节仍写入解析日志。 */
internal const val CHAIN_READY = "√该链路可跑"
internal const val CHAIN_BLOCKED = "×该链路不可跑"

internal fun chainStatusLabel(detail: String?): String =
    if (detail?.startsWith("✓") == true) CHAIN_READY else CHAIN_BLOCKED

/** 只按已解析的完整符号表判断 sig_enforce 是否存在；空表（未解析/解析失败）返回 null。 */
internal fun sigEnforcePresence(symbols: Map<String, Long>): Boolean? = when {
    symbols.isEmpty() -> null
    symbols.containsKey("sig_enforce") -> true
    else -> false
}

internal fun sigEnforceLabel(state: Boolean?): String = when (state) {
    true -> "是"
    false -> "否"
    null -> "未标定"
}

/**
 * 标定页的全部逻辑：解析 boot.img → 出 offsets / 符号表 / call site → 组 profile → 存/分享/下发。
 *
 * 以前这些状态挂在 8 个 View 上（EditText/TextView/MaterialCardView），旋转一次就全丢；
 * 现在放在 ViewModel 里，界面只读状态。
 */
class CalibrationModel(app: Application) : AndroidViewModel(app) {

    var kernel by mutableStateOf("未解析"); private set
    var btfLabel by mutableStateOf("未解析"); private set
    var symsLabel by mutableStateOf("未解析"); private set
    /** EK-W1（CVE-2026-99491）那份 profile 的状态：这一份才决定 99491 能不能直接跑。 */
    var wacomLabel by mutableStateOf("未标定"); private set
    var wacomOk by mutableStateOf(false); private set
    /**
     * 9.688（用户 m11905「标定解析器也要更新 适配新的4个链路」）：143204 那份上游扁平 profile。
     * 这条是「现场造 profile 才能跑」的第二条链（第一条是 99491）；98260 自 9.702 起也改为现场动态生成。
     */
    var ek143204Label by mutableStateOf("未标定"); private set
    var ek143204Ok by mutableStateOf(false); private set
    /** 98260 的本机 profile 状态（按本机 boot 动态生成 17 项 profile）。 */
    var m698260Label by mutableStateOf("未标定"); private set
    var m698260Ok by mutableStateOf(false); private set
    /** 六条可用链的逐条结论：链路名 → CHAIN_READY 或 CHAIN_BLOCKED。标定页列表直接读它。 */
    val chainRows = mutableStateListOf<Pair<String, String>>()
    /** 导入 boot 后从解析出的完整符号表判断是否含 sig_enforce；null 表示尚未得到符号表。 */
    var sigEnforce by mutableStateOf<Boolean?>(null); private set
    var busy by mutableStateOf(false); private set
    var ready by mutableStateOf(false); private set
    var canSave by mutableStateOf(false); private set
    var showAdvanced by mutableStateOf(false); private set

    var advTimer by mutableStateOf<String?>(null)
    var advCred by mutableStateOf<String?>(null)
    var advTask by mutableStateOf<String?>(null)
    var advTaskBytes by mutableStateOf<String?>(null)

    val logLines = mutableStateListOf<String>()
    var message by mutableStateOf<String?>(null)
    var shareIntent by mutableStateOf<Intent?>(null)

    private var offsets: Offsets? = null
    private var lastCall: CallSiteFinder.Result? = null
    private var btf: Btf? = null
    private var profile: ConfigGen.Profile? = null
    private var savedFile: File? = null
    private var syms: Map<String, Long> = emptyMap()
    private var release = "?"
    /** 99491 用的那份扁平 JSON；与上面 ConfigGen 那套 profile 是两码事。 */
    private var wacomJson: String? = null
    /** 99235 表外引擎用的本机 BTF 布局（25 字段 + cred 槽）；仅本次标定有效。 */
    private var ek99235Layout: Map<String, String>? = null

    private fun log(line: String) {
        line.lineSequence().forEach { l -> ringAppend(logLines, l, MAX_LINES) }
    }

    fun clearLog() {
        logLines.clear()
    }

    fun analyze(resolver: ContentResolver, uri: Uri) {
        if (busy) return
        busy = true
        ready = false
        canSave = false
        clearLog()
        offsets = null
        lastCall = null
        syms = emptyMap()
        release = "?"
        kernel = "未解析"
        btfLabel = "未解析"
        symsLabel = "未解析"
        wacomJson = null
        ek99235Layout = null
        wacomOk = false
        wacomLabel = "未标定"
        ek143204Ok = false
        ek143204Label = "未标定"
        m698260Ok = false
        m698260Label = "未标定"
        chainRows.clear()
        sigEnforce = null
        showAdvanced = false
        btf = null
        ek99235Layout = null
        btfLabel = "未解析"

        viewModelScope.launch {
            // 六条链各自的结论，最后一次落到 chainRows。98260 不再是「门槛」。
            var c53361: String? = null
            var c99235: String? = null
            var c99491: String? = null
            var c143204: String? = null
            var c98260: String? = null
            var c97935: String? = null
            try {
                log("opening file...")
                var header = withContext(Dispatchers.IO) { readHeader(resolver, uri) }
                if (header == null || header.size < 64) {
                    fail("标定失败：读不到文件头")
                    return@launch
                }

                // 以前这里只会提示「请在电脑上 zstd -d」，现在直接就地解，用户只需要选文件。
                var unpacked: java.io.File? = null
                val outer = withContext(Dispatchers.IO) { BootImage.containerOf(header) }
                if (outer != null && ImageUnpack.canUnpack(outer)) {
                    log("外层是 " + outer + "，正在解压（大文件要几十秒）...")
                    unpacked = withContext(Dispatchers.IO) {
                        ImageUnpack.unpack(getApplication(), resolver, uri, outer) { msg -> log(msg) }
                    }
                    if (unpacked == null) {
                        fail("标定失败：" + BootImage.containerHint(outer))
                        return@launch
                    }
                    header = withContext(Dispatchers.IO) { readHeader(resolver, Uri.fromFile(unpacked)) }
                    if (header == null || header.size < 64) {
                        fail("标定失败：解压后读不到文件头")
                        return@launch
                    }
                    log("解压后认出 boot 头，继续解析")
                }
                val totalSize = withContext(Dispatchers.IO) {
                    if (unpacked != null) unpacked.length() else fileSize(resolver, uri)
                }
                val info = try {
                    BootImage.parseHeader(header, totalSize)
                } catch (e: BootImage.Unsupported) {
                    fail("标定失败：${e.message}")
                    return@launch
                }
                if (info == null) {
                    val box = BootImage.containerOf(header)
                    if (box != null) log("! 认出来了：外层是 " + box + "，不是 boot 头")
                    fail("标定失败：" + BootImage.containerHint(box ?: ""))
                    return@launch
                }
                log(
                    "boot 头: version=${if (info.headerVersion < 0) "raw Image" else info.headerVersion}" +
                        " kernel=${info.kernelSize / 1024 / 1024} MiB",
                )

                val image = withContext(Dispatchers.IO) {
                    readKernel(resolver, unpacked?.let { Uri.fromFile(it) } ?: uri, info)
                }
                if (image == null || image.isEmpty()) {
                    fail("标定失败：切不出 kernel 段")
                    return@launch
                }
                if (image.size.toLong() < info.kernelSize.toLong()) {
                    fail("标定失败：kernel 段只读到 " + image.size + " / " + info.kernelSize + " 字节")
                    return@launch
                }
                log("kernel segment: ${image.size / 1024 / 1024} MiB")
                // before kallsyms/BTF scanning; zstd is reported instead of silently failing.
                val inflated = withContext(Dispatchers.IO) { BootImage.inflateKernel(image) }
                val kern = inflated.first
                if (inflated.second != null) {
                    log("kernel is compressed (${inflated.second}) -> inflated ${kern.size / 1024 / 1024} MiB")
                    if (inflated.second!!.endsWith("(failed)")) {
                        log("! 这段 kernel 解不开（" + inflated.second + "）：请在电脑上把 boot.img 里的 kernel 抽出来、zstd -d 解开后再导入")
                    }
                }
                release = BootImage.kernelRelease(kern) ?: "?"
                if (release == "?" && inflated.second != null) {
                    log("! still no release string after inflating: this image may use a container we do not decode")
                }
                log("kernel: $release")
                kernel = if (release == "?" || release.isBlank()) "已解析（无版本串）" else release

                // ---- BTF
                log("looking for embedded BTF...")
                val btfBytes = withContext(Dispatchers.IO) { BootImage.extractBtf(kern) }
                if (btfBytes == null) {
                    log("! no BTF in image (may be stripped in this build)")
                } else {
                    log("BTF: ${btfBytes.size / 1024} KiB")
                    runCatching { Btf.parse(btfBytes) }.onSuccess { parsed ->
                        btf = parsed
                        ek99235Layout = EkProfileForge.structure99235(parsed)
                        if (ek99235Layout == null) {
                            c99235 = "缺 BTF 字段"
                            log("! 99235 BTF 布局不完整（需 task_struct/cred/trace_event_*/event_trigger_data/hist_trigger_data 等 25 字段）")
                        } else {
                            c99235 = "✓ 25 个 BTF 字段 + cred 槽"
                            log("✓ 99235 结构布局：25 个 BTF 字段 + cred 槽 0x400")
                        }
                        runCatching { ConfigGen.offsetsFromBtf(parsed) }.onSuccess { off ->
                            offsets = off
                            log(off.pretty())
                            btfLabel = "已解析"
                            val ts = parsed.sizeOf("task_struct")
                            val ki = parsed.sizeOf("k_itimer")
                            log(
                                "sizeof  task_struct=${ts?.let { "0x" + Integer.toHexString(it) } ?: "?"}" +
                                    "  k_itimer=${ki?.let { "0x" + Integer.toHexString(it) } ?: "?"}" +
                                    "（尺寸来自 BTF，换内核自动跟着变）",
                            )
                            if (off.credUid != 8) {
                                log("! cred.uid=${off.credUid}: payload assumes uid@8; build_fake_cred() needs matching change")
                            }
                        }.onFailure { log("! BTF struct missing: ${it.message}") }
                    }.onFailure { log("! BTF parse failed: ${it.message}") }
                }

                // ---- kallsyms
                log("scanning kallsyms (~5-20s)...")
                val found = withContext(Dispatchers.IO) {
                    KallsymsFinder.find(kern) { msg -> log(msg) }
                }
                if (found == null) {
                    log("! kallsyms not found")
                    log("  tried all three layouts: 6.4+ BASE_RELATIVE, 6.1/5.15 relative, 4.19/5.4 absolute"); 
                    log("  if the kernel segment is compressed in a way we do not decode (zstd), import a raw Image instead");
                    log("  if CONFIG_KALLSYMS=n or the tables were stripped, no layout can be recovered")
                    fail("标定失败：扫不到符号表（这版内核布局还没适配）")
                } else {
                    syms = found.symbols
                    sigEnforce = sigEnforcePresence(syms)
                    when (sigEnforce) {
                        true -> log("· 内核强制签名：是（boot 全符号表含 sig_enforce）")
                        false -> log("· 内核强制签名：否（boot 全符号表未含 sig_enforce）")
                        null -> {}
                    }
                    symsLabel = "${syms.size} 个符号"
                    log("symbols=${syms.size} relative_base=0x${java.lang.Long.toHexString(found.relativeBase)}")
                    // 动态 BL 返址锚点（gdb3d 那批 6.1 的 skb +0x78 错，实测 +0x94）。
                    val (dynCred, dynSkb) = runCatching { Ek53361Gen.dynAnchors(kern, found.relativeBase, syms) }.getOrNull() ?: (null to null)
                    if (dynCred != null || dynSkb != null) {
                        log("✓ 53361 动态锚点: cred=" + (dynCred?.let { "0x" + java.lang.Long.toHexString(it) } ?: "固定") + " skb=" + (dynSkb?.let { "0x" + java.lang.Long.toHexString(it) } ?: "固定"))
                    }
                    val app = getApplication<Application>()
                    val ekSymsText = EkSymsStore.build(syms, release, dynCred, dynSkb)
                    val ekSymsBytes = ekSymsText.toByteArray(Charsets.UTF_8)
                    val ekSyms = withContext(Dispatchers.IO) {
                        runCatching { EkSymsStore.save(app, release, syms, dynCred, dynSkb, found.ambiguousNames, ek99235Layout) }.getOrNull()
                    }
                    if (ekSyms == null) {
                        c53361 = "缺本机符号表（不可跑）"
                        c99235?.let { c99235 = "缺本机符号表（不可跑）" }
                        log("! ek-syms: 本机符号表没存下，53361/99235 本机 profile 无法生成")
                    } else {
                        log("✓ ek-syms: " + syms.size + " names, " + ekSyms.length() + " B 已保存（本机原始符号表，供各链按需生成 profile）")
                        // 标定时就用各链真实的生成器跑一遍：不是“存了符号表就算能跑”，
                        // 缺某个链接/锚点/BTF 字段的链直接标为不可跑，其余链继续。
                        val p53361 = runCatching { Ek53361Gen.build(app, release, Ek53361Table.kmiOf(release), ekSymsBytes) }.getOrNull()
                        if (p53361 != null) {
                            c53361 = "✓ profile 已生成（" + syms.size + " 符号" + (if (dynCred != null || dynSkb != null) " + 动态锚点" else "") + "）"
                            log("✓ 53361 profile: " + p53361.length + " B，KMI " + Ek53361Table.kmiOf(release) + "，五锚点齐备，本机可用")
                        } else {
                            c53361 = "缺符号或 KMI 模板（不可跑）"
                            log("! 53361 profile 生成失败：本机符号表缺 worker/selinux/prepare_creds/skb/core_pattern 之一，或 KMI 无精确模板；该链不可跑")
                        }
                        val p99235 = if (ek99235Layout == null) null else EkProfileForge.forge99235Text(release, ekSymsBytes, ek99235Layout)
                        if (p99235 != null) {
                            c99235 = "✓ profile 已生成（7 链接 + 58 结构键）"
                            log("✓ 99235 profile: " + p99235.length + " B，7 个链接 + BTF 布局 + cred 槽齐备，本机可用")
                        } else {
                            c99235 = if (ek99235Layout == null) "缺 BTF 字段（不可跑）" else "缺符号：需 7 个链接（不可跑）"
                            log("! 99235 profile 生成失败：" + (if (ek99235Layout == null) "BTF 结构布局不完整" else "本机符号表缺 trace_event_reg/global_trace/named_triggers/trigger_hist_cmd/init_task/ok_to_free_tracepoints/selinux_state 之一") + "；该链不可跑")
                        }
                    }
                    if (offsets == null) {
                        log("no BTF in image; mining struct offsets from instructions...")
                        runCatching { ConfigGen.offsetsFromCode(kern, syms, found.relativeBase) }
                            .onSuccess { off ->
                                if (off == null) {
                                    log("! not mined from instructions either (init_posix_timers / cred_init / fork_init / exit_creds)")
                                } else {
                                    offsets = off
                                    log(off.pretty())
                                    log("(source: kmem_cache_create sizeof arg + exit_creds STR XZR)")
                                }
                            }
                            .onFailure { log("! instruction parse failed: ${it.message}") }
                    }
                    val missing = ConfigGen.REQUIRED_SYMBOLS.filter { (syms[it] ?: 0L) == 0L }
                    runCatching { CallSiteFinder.find(kern, syms, found.relativeBase) }
                        .getOrNull()
                        ?.let { cs ->
                            lastCall = cs
                            advTimer = "0x" + Integer.toHexString(cs.timerOffset)
                            advCred = "0x" + Integer.toHexString(cs.credLow21)
                            advTask = "0x" + Integer.toHexString(cs.taskLow21)
                            log("✓ call site derived (disasm bl kmem_cache_alloc*):")
                            cs.detail.forEach { log("   $it") }
                        }
                        ?: run {
                            // 这里只影响可保存的旧式 ConfigGen profile，不参与链路可用性判定。
                            showAdvanced = true
                            log("! 找不到 kmem_cache_alloc 调用点：只影响可保存的旧式 profile，不影响链路可用性")
                        }

                    if (missing.isEmpty()) {
                        log("✓ all 7 required symbols present")
                        ConfigGen.REQUIRED_SYMBOLS.forEach { name ->
                            log("   ${name.padEnd(18)} 0x${java.lang.Long.toHexString(syms[name]!!)}")
                        }
                    } else {
                        log("! missing symbols: ${missing.joinToString()}")
                    }
                }

                // ---- EK-W1（CVE-2026-99491）的 profile：这条链的键跟上面那套完全无关，单独算一份
                buildWacomProfile(kern, found?.relativeBase ?: 0L)
                c99491 = if (wacomOk) "✓ " + wacomLabel else wacomLabel

                // ---- 143204：第五条链，同样只吃自己的扁平 JSON
                build143204Profile()
                if (ek143204Ok) c143204 = "✓ " + ek143204Label else c143204 = ek143204Label

                // ---- 98260：从本机内核镜像派生 17 项 profile 并保存，运行时不再内置地址表
                buildM6Profiles(kern, found?.relativeBase ?: 0L)
                c98260 = if (m698260Ok) "✓ " + m698260Label else "✗ " + m698260Label

                // 97935：从本机镜像、嵌入 kallsyms 与 BTF 现场推导完整档案并保存。
                run {
                    val parsed = btf
                    val app = getApplication<Application>()
                    if (parsed == null || syms.isEmpty() || release == "?") {
                        c97935 = if (Ek97935Runner.profileFor(ChainKind.EK97935, release, app) != null) "✓ 随包精确档案" else "缺 BTF 或符号表（不可跑）"
                        log("! 97935: 本机标定缺 BTF/符号表；$c97935")
                    } else {
                        val pointer = parsed.struct("hist_field")?.members?.none { it.name == "fn_num" } == true
                        val base = Ek97935Runner.template(app, pointer)
                        val built = if (base == null) Ek97935Calibration(false, reason = "随包模板缺失") else Ek97935Calibrator.derive(release, kern, parsed, syms, base, base)
                        if (!built.ok || built.profile == null) {
                            c97935 = "标定失败：${built.reason ?: "未知"}"
                            log("! 97935: $c97935")
                        } else if (!Ek97935Profiles.save(app, release, built.profile)) {
                            c97935 = "档案写入失败"
                            log("! 97935: 推导完成但档案未通过校验或无法写入")
                        } else {
                            c97935 = "✓ profile 已生成（${built.values.size} 项）"
                            log("✓ 97935 profile: ${built.values.size} 项，${built.profile.toByteArray().size} B，已保存 · ${Ek97935Profiles.assetName(release)}")
                        }
                    }
                }

                // 旧式 ConfigGen profile 只保留“保存/分享”能力，不再决定页面结论或向设备下发配置。
                if (offsets != null && syms.isNotEmpty()) profile = buildProfile()

                // 98260 改为动态 profile 后，「这台能不能提权」不再由 task_struct / k_itimer 那套旧锚点定生死：
                // 六条链各自有结论，任一条拿到可用参数就算这台有得跑（9.688，用户 m11905）。
                chainRows.clear()
                chainRows.add(CHAIN_NAMES[0] to chainStatusLabel(c53361))
                chainRows.add(CHAIN_NAMES[1] to chainStatusLabel(c99491))
                chainRows.add(CHAIN_NAMES[2] to chainStatusLabel(c99235))
                chainRows.add(CHAIN_NAMES[3] to chainStatusLabel(c143204))
                chainRows.add(CHAIN_NAMES[4] to chainStatusLabel(c98260))
                chainRows.add(CHAIN_NAMES[5] to chainStatusLabel(c97935))
                val chainOk = listOf(c53361, c99491, c99235, c143204, c98260, c97935).count { it?.startsWith("✓") == true }
                if (chainOk > 0) {
                    ready = true
                    canSave = true
                } else {
                    fail("标定失败：六条链都没拿到可用参数（缺 BTF、缺符号表，或 KMI 不适配）")
                }
            } catch (t: Throwable) {
                if (t is kotlinx.coroutines.CancellationException) throw t
                fail("标定失败：" + (t.message ?: t.javaClass.simpleName))
            } finally {
                // 导入失败或中途取消时也给出六条链的确定结论，不留下上一轮或空白状态。
                if (chainRows.isEmpty()) CHAIN_NAMES.forEach { chainRows.add(it to CHAIN_BLOCKED) }
                busy = false
            }
        }
    }

    private fun fileSize(resolver: ContentResolver, uri: Uri): Long = runCatching {
        resolver.openFileDescriptor(uri, "r")?.use { it.statSize } ?: -1L
    }.getOrDefault(-1L)

    /**
     * 99491 的 profile 与上面 ConfigGen 那套是两套东西：payload 要的是扁平 JSON、绝对符号地址、
     * cred 分配点低 21 位、cap 位图。算完直接落盘，提权时 ExtractEngine 会优先推这一份。
     */
    /**
     * 9.688（用户 m11905）：CVE-2026-143204 的本机 profile。
     *
     * 上游 uar 只吃它自己那套扁平 JSON（payload/src/ek143204/profile.c 里 PJ_NUM/PJ_STR 两张表），
     * 所以这里不是「再拼一份 cfg」：结构项全部用本机 BTF 现算，5 个符号从本机 kallsyms 取，
     * 常量项照上游写死，最后跑一遍 uar 自己的几何自检 —— 过了才落盘，运行期只认 release 全串相等。
     */
    private fun build143204Profile() {
        if (EkHonorProfile.isHonor(release)) {
            // g160 运行的是 Honor 源生 C 引擎，只认随包官方 75 键档案；
            // 不能再用旧 forge 生成 legacy 缓存，否则同一 release 会出现两份互相冲突的档案。
            if (Ek143204.honorProfile(getApplication(), release) == null) {
                ek143204Label = "Honor 官方档案缺失或损坏"
                log("! 143204 Honor: 随包官方档案缺失、校验失败或与 $release 不匹配；该链不可跑")
                return
            }
            ek143204Ok = true
            ek143204Label = "Honor 官方源档案（75 键，静态绑定）"
            log("✓ 143204 Honor: 官方 75 键档案校验通过，使用源生 C 引擎（不生成 legacy 本机档）")
            return
        }
        if (!EkProfileForge.supports143204(release)) {
            ek143204Label = if (release == "?" || release.isBlank()) "缺版本串" else "KMI 不适配"
            log("! 143204 skipped: 这条链只适配 5.15/6.1/6.6/6.12/6.18（39 位 VA + 整套 slide/heap 常量；5.15 与 6.x 的偏移都能从镜像现场推），本机是 $release")
            return
        }
        val parsed = btf
        if (parsed == null) {
            ek143204Label = "缺 BTF"
            log("! 143204 skipped: 要镜像内嵌 BTF 才算得出 sk_buff/cred/tcp_sock/binder_proc 几何")
            return
        }
        if (syms.isEmpty()) {
            ek143204Label = "缺符号表"
            log("! 143204 skipped: 本机 kallsyms 没扫出来")
            return
        }
        val missing = EkProfileForge.SYMS_143204.filter { name ->
            // kallsyms exports tracepoints with a leading double underscore.
            val v = syms[name] ?: if (name == "tracepoint_sys_exit") syms["__tracepoint_sys_exit"] else null
            (v ?: 0L) == 0L
        }
        if (missing.isNotEmpty()) {
            ek143204Label = "缺符号 " + missing.size + " 个"
            log("! 143204: 本机 kallsyms 缺 " + missing.joinToString() + "（上游 profile.c 这五个都是必填）")
            return
        }
        val (layout, why) = EkProfileForge.structure143204Detail(parsed)
        if (layout == null) {
            ek143204Label = "BTF 几何缺项"
            log("! 143204: " + (why ?: "布局算不出"))
            return
        }
        val json = EkProfileForge.forge143204(release, syms, layout)
        if (json == null) {
            ek143204Label = "拼 profile 失败"
            log("! 143204: 42 键拼装失败（缺项，或 uar 的几何自检没过）")
            return
        }
        val saved = Ek143204Store.save(getApplication(), release, json)
        if (saved == null) {
            ek143204Label = "已算完（存不下）"
            log("! 143204 profile built but could not be saved")
            return
        }
        ek143204Ok = true
        ek143204Label = "已解析（" + layout.size + " 项 / " + saved.length() + " B）"
        log("✓ 143204 profile: 38 数值 + 5 符号 + 4 字符串，几何自检通过，" + saved.length() + " B, saved")
        log("  uar 只在 uname().release == " + release + " 时加载它（上游 strcmp 整串，不做近似匹配）")
    }

    /** 98260：从解压后的内核镜像反汇编、BTF 与全符号表派生可编辑 profile，保存到本机。 */
    private fun buildM6Profiles(image: ByteArray, relativeBase: Long) {
        val parsed = btf
        if (parsed == null || syms.isEmpty() || relativeBase == 0L || release == "?") {
            m698260Ok = false
            m698260Label = "缺内核镜像、BTF 或全符号表"
            log("! 98260(EK-98260): " + m698260Label)
            return
        }
        val result = runCatching { Ek98260Calibrator.derive(release, image, relativeBase, syms, parsed) }
            .getOrElse { Ek98260Calibration(false, reason = it.message ?: it.javaClass.simpleName) }
        if (!result.ok || result.profile == null) {
            m698260Ok = false
            m698260Label = "标定失败：" + (result.reason ?: "未知原因")
            log("! 98260(EK-98260): " + m698260Label)
            return
        }
        val saved = Ek98260Profiles.save(getApplication(), release, result.profile)
        if (!saved) {
            m698260Ok = false
            m698260Label = "profile 写入失败"
            log("! 98260(EK-98260): " + m698260Label + " · " + Ek98260Profiles.assetName(release))
            return
        }
        m698260Ok = true
        m698260Label = "已标定并保存（" + result.values.size + " 项）"
        log("✓ 98260(EK-98260): " + m698260Label + " · " + Ek98260Profiles.assetName(release))
        for ((k, v) in result.values) log("   " + k.padEnd(24) + v)
    }
    private fun buildWacomProfile(image: ByteArray, relativeBase: Long) {
        val parsed = btf
        if (parsed == null || syms.isEmpty() || relativeBase == 0L) {
            log("! 99491 profile skipped: it needs embedded BTF plus kallsyms")
            wacomLabel = "缺 BTF 或符号表"
            return
        }
        val ctx = getApplication<Application>()
        val template = runCatching {
            ctx.assets.open(WACOM_TEMPLATE).use { it.readBytes().toString(Charsets.UTF_8) }
        }.getOrNull()
        if (template == null) {
            log("! 99491 profile skipped: asset " + WACOM_TEMPLATE + " missing")
            wacomLabel = "模板缺失"
            return
        }
        val page = runCatching {
            android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE).toInt()
        }.getOrDefault(4096)
        val built = WacomCalib.build(template, release, page, image, relativeBase, syms, parsed)
        built.notes.forEach { log("· 99491: $it") }
        if (!built.ok) {
            built.problems.take(10).forEach { log("! 99491: $it") }
            log("! 99491 profile unusable: ${built.problems.size} problem(s)")
            wacomLabel = "不合格（${built.problems.size} 项）"
            return
        }
        val saved = WacomCalibStore.save(ctx, release, built.json)
        if (saved == null) {
            log("! 99491 profile built but could not be saved")
            wacomLabel = "已解析（存不下）"
            return
        }
        wacomJson = built.json
        wacomOk = true
        wacomLabel = "已解析（${built.derived} 项 / ${saved.length()} B）"
        log("✓ 99491 profile: ${built.derived} values derived, ${saved.length()} B, saved")
        log("  the chain will use it as long as uname().release == " + release)
        buildSymsTable()
    }

    /**
     * 9.404: --ksu 的第一步是 ko_syms_check()，表头 release 必须与 uname -r 全串相等，
     * 否则 ko_patch 报 syms_release、payload 在 UAF 之前就退出。内置表只有三条 build，
     * 所以标定时顺手用这台镜像的 kallsyms 现造一张，名字集合照家族挑模板。
     */
    private fun buildSymsTable() {
        val rel = release
        if (rel == "?" || rel.isBlank()) {
            log("! ko-syms skipped: no release string in this image")
            return
        }
        val ctx = getApplication<Application>()
        // 9.716: 用「所有管理器 ko 的 UND 并集 + loader 锚点」超集替代家族模板的 22–28 名，
        // 这样未来 ko_patch 加导入符号也不缺，标定出的表一次到位。
        val unionText = runCatching {
            ctx.assets.open(WacomSyms.UNION_ASSET).use { it.readBytes().toString(Charsets.UTF_8) }
        }.getOrNull()
        if (unionText.isNullOrBlank()) {
            log("! ko-syms union asset missing: assets/" + WacomSyms.UNION_ASSET)
            return
        }
        val built = WacomSyms.buildUnion(unionText, rel, syms)
        if (built.symbols == 0) {
            log("! ko-syms: none of the union names exist in this kallsyms")
            return
        }
        if (built.missing.isNotEmpty()) {
            log(
                "· ko-syms: " + built.missing.size + " name(s) absent from this kallsyms: " +
                    built.missing.take(6).joinToString(",") +
                    (if (built.missing.size > 6) ",…" else ""),
            )
        }
        val saved = WacomCalibStore.saveSyms(ctx, rel, built.text)
        if (saved == null) {
            log("! ko-syms built but could not be saved")
            return
        }
        log("✓ ko-syms: " + built.symbols + " symbols (UND-union superset), " + saved.length() + " B, saved")
    }

    private fun fail(msg: String) {
        log("! $msg")
    }

    private fun readHeader(resolver: ContentResolver, uri: Uri): ByteArray? = runCatching {
        resolver.openFileDescriptor(uri, "r")!!.use { pfd ->
            FileInputStream(pfd.fileDescriptor).use { input ->
                val head = ByteArray(4096)
                var read = 0
                while (read < head.size) {
                    val n = input.read(head, read, head.size - read)
                    if (n <= 0) break
                    read += n
                }
                head.copyOf(read)
            }
        }
    }.getOrNull()

    private fun readKernel(resolver: ContentResolver, uri: Uri, info: BootImage.Info): ByteArray? = runCatching {
        resolver.openFileDescriptor(uri, "r")!!.use { pfd ->
            FileInputStream(pfd.fileDescriptor).use { input ->
                BootImage.readKernel(input, info)
            }
        }
    }.getOrNull()

    /** 用当前解析结果组装一个可保存/分享的 profile。 */
    fun buildProfile(): ConfigGen.Profile? {
        val off = offsets ?: return null
        if (syms.isEmpty()) return null
        val rel = if (release == "?" || release.isBlank()) ConfigGen.Baseline.release else release
        val ev = if (Shell.connected()) TraceEvents.read { } else null
        val measured = ConfigGen.Measured(
            // 缺值一律 0，不拿 6.6 基线常量冒充本机实测。
            timerSiteOffset = parseHex(advTimer, 0),
            credSiteLow21 = parseHex(advCred, 0),
            taskAllocLow21 = parseHex(advTask, 0),
            taskAllocBytes = btf?.sizeOf("task_struct") ?: parseHex(advTaskBytes, 0),
            credReq = off.credSize,
            credAlloc = ConfigGen.credSlabObjectBytes(off.credSize),
            evCacheAlloc = ev?.get(0) ?: 269,
            evCacheFree = ev?.get(1) ?: 272,
            evPageAlloc = ev?.get(2) ?: 275,
            evPageFree = ev?.get(3) ?: 273,
            evPcpuDrain = ev?.get(4) ?: 277,
        )
        return assembleProfile(
            release = rel,
            syms = syms,
            off = off,
            measured = measured,
            timerAbs = lastCall?.timerAbs,
            credAbs = lastCall?.credAbs,
            timerFallback = parseHex(advTimer, 0),
        )
    }

    fun saveProfile() {
        val p = profile ?: buildProfile() ?: run { message = "先选 boot.img 解析完"; return }
        val ctx = getApplication<Application>()
        runCatching { ProfileStore.save(ctx, p) }
            .onSuccess {
                savedFile = it
                log("✓ profile saved: ${it.absolutePath}")
                message = "已保存 profile"
                AppState.needsReprobe = true
            }
            .onFailure { log("! save failed: ${it.message}") }
    }

    fun importProfile(resolver: ContentResolver, uri: Uri) {
        viewModelScope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching {
                    resolver.openInputStream(uri)!!.use { it.readBytes().toString(Charsets.UTF_8) }
                }.getOrNull()
            }
            val p = text?.let { runCatching { ProfileStore.parse(it) }.getOrNull() }
            if (p == null) {
                log("! not a valid profile file")
                return@launch
            }
            ProfileStore.save(getApplication(), p)
            log("✓ profile imported: ${p.name} (kernel ${p.release})")
            message = "已导入：${p.name}"
            AppState.needsReprobe = true
        }
    }

    fun shareProfile() {
        val ctx = getApplication<Application>()
        var f = savedFile
        if (f == null) {
            // buildProfile 会顺带读一次 trace events，只算一次
            val p = profile ?: run {
                if (offsets == null || syms.isEmpty()) null else buildProfile()
            }
            if (p == null) {
                message = "先解析 boot.img"
                return
            }
            f = runCatching { ProfileStore.save(ctx, p).also { savedFile = it } }
                .getOrElse {
                    message = "分享失败：$it"
                    return
                }
        }
        runCatching {
            val uri = androidx.core.content.FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f)
            shareIntent = Intent.createChooser(
                Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                },
                "分享 profile",
            )
        }.onFailure { message = "分享失败：$it" }
    }

    private companion object {
        const val MAX_LINES = 600
        /** 99491 payload 的键序模板，必须与 assets 里那份一致。 */
        const val WACOM_TEMPLATE = "payload/ek99491tracefs/ek99491tracefs-profile-6.6.json"
    }
}
