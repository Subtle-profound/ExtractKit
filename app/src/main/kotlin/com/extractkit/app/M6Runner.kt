package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * M6+Forge 原生编排链：CVE-2026-98260（POSIX timer / k_itimer）与 CVE-2026-99490（Wacom worktouch）。
 * 资产原样随包（payload/m6），运行时从已安装管理器 APK 用 m6prep 现切 manager.ko/ksud，
 * 再跑随包 route 脚本。kopatch 模式加载修补后的模块并认领管理器；lateload 模式由 ek_finalize.sh 交接 ksud late-load。
 */
internal object M6Runner {
    const val DIR = "/data/local/tmp/m6forge"
    private const val BUNDLE = "$DIR/bundle"
    private const val WORK = "$DIR/work"
    private const val MGR = "$BUNDLE/mgr"
    private const val ASSET = "payload/m6"
    private const val DEADLINE_SEC = 1800L

    internal val BINS = listOf(
        "exploit-98260", "exploit-98260-g7db", "dynload", "su98260", "sucall",
        "exploit-98260-dyn", "libmagicroot.so",
        "m6prep", "kopatch", "cve99490", "ksuhook.ko", "ksuselhide.ko", "ksufeature.ko", "hme_fix.ko",
    )
    internal val SCRIPTS = listOf("common.sh", "ensure_manager.sh", "route98260.sh", "route98260-dyn.sh", "route99490.sh")
    internal val BUNDLED_NAMES: List<String> get() = BINS + SCRIPTS
    private val PROFILES = listOf(
        "98260.json", "98260-g7db56fb8f741.json", "99490.profile",
        "99490-g7db56fb8f741.profile", "99490-geea2a15bc40e.profile",
    )
    private val SYMS = listOf(
        "6.1.157-android14-11-g84ffa64b710b.txt",
        "6.1.157-android14-11-g7db56fb8f741.txt",
        "6.1.157-android14-11-geea2a15bc40e.txt",
    )

    private data class ManagerSpec(val flavor: String, val candidates: List<String>)
    private fun managerSpec(pkg: String): ManagerSpec = when (pkg) {
        "me.weishu.kernelsu" -> ManagerSpec("kernelsu", listOf("lib/arm64-v8a/libksud.so"))
        "com.sukisu.nova" -> ManagerSpec("nova", listOf("lib/arm64-v8a/librellrckzlc.so", "lib/arm64-v8a/libksud.so"))
        "me.yuki.fina" -> ManagerSpec("fina", listOf("lib/arm64-v8a/libksud.so"))
        else -> ManagerSpec("kernelsu", listOf("lib/arm64-v8a/libksud.so"))
    }

    /**
     * 随包 route 只带三套 release 的资产；98260 在 geea2a15bc40e 上已修复。
     * ctx 非空时放宽白名单：只要本机 boot.img 标定过该 release，就用随包通用模板名承载生成版 profile
     * （生成版的符号地址来自本机 kallsyms，复合站点继承同 KMI 模板），不要求命中三组硬编码。
     */
    internal fun profileFor(kind: ChainKind, kernel: String, ctx: Context? = null): String? {
        val g84 = "6.1.157-android14-11-g84ffa64b710b"
        val g7db = "6.1.157-android14-11-g7db56fb8f741"
        val geea = "6.1.157-android14-11-geea2a15bc40e"
        val bundled = when (kind) {
            ChainKind.EK98260 -> when (kernel) {
                g84 -> "98260.json"
                g7db -> "98260-g7db56fb8f741.json"
                else -> null
            }
            ChainKind.EK99490 -> when (kernel) {
                g84 -> "99490.profile"
                g7db -> "99490-g7db56fb8f741.profile"
                geea -> "99490-geea2a15bc40e.profile"
                else -> null
            }
            else -> null
        }
        if (bundled != null) return bundled
        if (ctx != null && M6ProfileStore.bytesFor(ctx, kind, kernel) != null)
            return if (kind == ChainKind.EK99490) "99490.profile" else "98260.json"
        return null
    }

    private fun asset(ctx: Context, name: String): ByteArray? =
        runCatching { ctx.assets.open(name).use { it.readBytes() } }.getOrNull()

    private fun shellWord(v: String): String =
        if (v.isNotEmpty() && v.all { it.isLetterOrDigit() || it == '.' || it == '_' || it == '-' }) v
        else "'" + v.replace("'", "'\\''") + "'"

    private class ReaderDone(val error: Throwable?)

    suspend fun run(
        ctx: Context,
        kind: ChainKind,
        managerPkg: String,
        kernel: String,
        log: (String) -> Unit,
        onStage: (String) -> Unit,
        onPhase: ((RunPhase) -> Unit)? = null,
        loaderMode: String = "kopatch",
    ): Outcome {
        val label = if (kind == ChainKind.EK98260) "EK-98260" else "EK-99490"
        if (managerPkg.isBlank()) return Outcome(false, "EK_M6_NO_MANAGER", "没有根管理器包名")
        val profName = profileFor(kind, kernel, ctx)
            ?: return Outcome(false, "EK_M6_NO_KERNEL", "$label：内核 $kernel 既不在随包 M6 表，也没有本机 boot.img 标定档（随包仅 6.1.157 g84ffa/g7db" + (if (kind == ChainKind.EK99490) "/geea" else "") + "）")
        val mode = if (loaderMode == "lateload") "lateload" else "kopatch"
        if (kind == ChainKind.EK99490 && mode == "lateload")
            return Outcome(false, "EK_M6_LATELOAD_COUPLED", "EK-99490 的 credload 内建 finit_module 装载主 KO，无法分离为 ksud late-load；未开火、未写 armed")

        onPhase?.invoke(RunPhase.PREPARE)
        val pushes = mutableListOf<Triple<String, ByteArray, Boolean>>()
        for (n in BINS) {
            val b = asset(ctx, "$ASSET/bin/$n") ?: return Outcome(false, "EK_M6_NO_ASSET", "apk 缺少 payload/m6/bin/$n")
            pushes.add(Triple("$BUNDLE/bin/$n", b, true))
        }
        for (n in SCRIPTS) {
            val b = asset(ctx, "$ASSET/scripts/$n") ?: return Outcome(false, "EK_M6_NO_ASSET", "apk 缺少 payload/m6/scripts/$n")
            pushes.add(Triple("$BUNDLE/scripts/$n", b, n.endsWith(".sh")))
        }
        // 本机标定过的内核优先用生成版 profile 覆盖同名的随包模板（只换字节，路径/env 不变）。
        val generatedProfile = M6ProfileStore.bytesFor(ctx, kind, kernel)
        for (n in PROFILES) {
            var b = asset(ctx, "$ASSET/profiles/$n") ?: return Outcome(false, "EK_M6_NO_ASSET", "apk 缺少 payload/m6/profiles/$n")
            if (n == profName && generatedProfile != null) {
                b = generatedProfile
                log("· $label: 用本机 boot.img 标定的 $n 覆盖随包模板")
            }
            pushes.add(Triple("$BUNDLE/profiles/$n", b, false))
        }
        for (n in SYMS) {
            val b = asset(ctx, "$ASSET/syms/$n") ?: return Outcome(false, "EK_M6_NO_ASSET", "apk 缺少 payload/m6/syms/$n")
            pushes.add(Triple("$BUNDLE/syms/$n", b, false))
        }
        // 任意 release：随包只有三份符号表，其余内核用本机 boot.img 标定落下的全符号表，
        // 写到 route99490.sh 约定的 $BUNDLE/syms/$kernel.txt（kopatch 的 read_syms 认 NAME 0xADDR）。
        if (SYMS.none { it == "$kernel.txt" }) {
            val local = EkSymsStore.textFor(ctx, kernel)
            if (local != null)
                pushes.add(Triple("$BUNDLE/syms/$kernel.txt", local, false))
            else if (kind == ChainKind.EK99490)
                log("· $label: 警告 —— 本机没有 $kernel 的全符号表，99490 kopatch 可能因缺符号失败；请先做一次 boot.img 标定")
        }
        val (mk, mkOut) = Shell.exec(
            "mkdir -p $BUNDLE/bin $BUNDLE/scripts $BUNDLE/profiles $BUNDLE/syms $MGR $WORK 2>/dev/null; " +
                "rm -f $MGR/manager.ko $MGR/ksud $MGR/meta 2>/dev/null; chmod 0777 $DIR $BUNDLE $MGR $WORK 2>/dev/null; " +
                "test -w $MGR && test -w $WORK && echo EK_M6_DIR_OK=1",
        )
        if (mk != 0 || !mkOut.contains("EK_M6_DIR_OK=1"))
            return Outcome(false, "EK_M6_NO_DIR", "workdir 不可写: " + mkOut.trim().replace("\n", " | "))
        if (!ManagerAudit.deploy(ctx))
            return Outcome(false, "EK_M6_NO_STAGE", "ksu_stage.sh / ek_finalize.sh 下发失败")
        val ens = Shell.ensureFiles(pushes)
        if (ens.rc != 0) return Outcome(false, "EK_M6_PUSH_FAILED", ens.why)
        log("· $label: 已下发 " + pushes.size + " 个 M6 资产（" + mode + "，新推 ${ens.pushed}，复用 ${ens.skipped}）")

        // 1) 从管理器 APK 现切 manager.ko + ksud + meta。
        val (prc, pout) = Shell.exec("pm path " + shellWord(managerPkg))
        val apk = pout.lines().map { it.trim() }.firstOrNull { it.startsWith("package:") }?.removePrefix("package:")
            ?: return Outcome(false, "EK_M6_NO_APK", "pm path $managerPkg 失败: " + pout.trim().take(200))
        val spec = managerSpec(managerPkg)
        val prepCmd = "BUNDLE=$BUNDLE WORK=$WORK MGR=$MGR " +
            "$BUNDLE/bin/m6prep prep " + shellWord(apk) + " $MGR " + shellWord(kernel) + " " +
            shellWord(managerPkg) + " " + shellWord(spec.flavor) + " auto " + spec.candidates.joinToString(" ") { shellWord(it) } +
            " >$WORK/prep.txt 2>&1; echo PREP_RC=\$?; tail -n 25 $WORK/prep.txt"
        val (pr, pre) = Shell.exec(prepCmd)
        log("· $label: m6prep rc=$pr flavor=${spec.flavor}\n" + pre.trim())
        val (chk, chkOut) = Shell.exec("test -s $MGR/manager.ko && test -s $MGR/ksud && test -s $MGR/meta && echo EK_M6_MGR_OK=1")
        if (!chkOut.contains("EK_M6_MGR_OK=1"))
            return Outcome(false, "EK_M6_PREP_FAILED", "m6prep 没有产出 manager.ko/ksud/meta: " + pre.trim().takeLast(400))

        // 2) 跑 route。
        val syms = "$BUNDLE/syms/$kernel.txt"
        val profile = "$BUNDLE/profiles/$profName"
        val dyn98260 = kind == ChainKind.EK98260 && generatedProfile != null
        val script = when {
            dyn98260 -> "$BUNDLE/scripts/route98260-dyn.sh"
            kind == ChainKind.EK98260 -> "$BUNDLE/scripts/route98260.sh"
            else -> "$BUNDLE/scripts/route99490.sh"
        }
        val env = "WORK=$WORK BUNDLE=$BUNDLE MGR=$MGR RELEASE=" + shellWord(kernel) +
            " PKG=" + shellWord(managerPkg) + " FLAVOR=" + shellWord(spec.flavor) +
            " PROFILE=$profile SYMS=$syms EXTRACTKIT_LOADER=$mode" +
            " EXTRACTKIT_STAGE=/data/local/tmp/extract-kit/ksu_stage.sh COMMON_SH=$BUNDLE/scripts/common.sh "
        val dynEnv = if (dyn98260)
            "CVE98260_PROFILE=$profile CVE_ROOT_SCRIPT=/data/local/tmp/extract-kit/ksu_stage.sh "
        else ""
        onPhase?.invoke(RunPhase.EXEC)
        val session = Shell.stream(env + dynEnv + "sh $script", tracked = true)
            ?: return Outcome(false, "EK_M6_NO_SHELL", Shell.error() ?: "UserService 未连接")
        val queue = LinkedBlockingQueue<Any>()
        val reader = Thread {
            var failure: Throwable? = null
            try {
                java.io.BufferedReader(java.io.InputStreamReader(session.input, Charsets.UTF_8)).use { br ->
                    while (true) { val line = br.readLine() ?: break; queue.put(line) }
                }
            } catch (t: Throwable) {
                failure = t
            } finally {
                runCatching { queue.put(ReaderDone(failure)) }
            }
        }.apply { isDaemon = true; name = "m6-reader"; start() }

        val okIds = mutableSetOf<String>()
        var failLine = ""
        var done = false
        var crown = false
        var finalize = false
        val notes = StringBuilder()
        val deadline = System.currentTimeMillis() + DEADLINE_SEC * 1000L
        var timedOut = false
        var finished = false
        var readerError: Throwable? = null
        try {
            loop@ while (true) {
                currentCoroutineContext().ensureActive()
                val item = queue.poll(150, TimeUnit.MILLISECONDS)
                if (item == null) {
                    if (System.currentTimeMillis() > deadline) { timedOut = true; break@loop }
                    continue@loop
                }
                if (item is ReaderDone) { readerError = item.error; finished = true; break@loop }
                val line = item as String
                log(line)
                if (line.startsWith("@@")) notes.appendLine(line)
                when {
                    line.startsWith("@@STEP|") -> {
                        val parts = line.split("|")
                        onStage(label.removePrefix("EK-") + " · " + (parts.getOrNull(2) ?: parts.getOrNull(1).orEmpty()))
                    }
                    line.startsWith("@@OK|") -> {
                        val id = line.split("|").getOrNull(1).orEmpty()
                        okIds.add(id)
                        if (id == "crown") crown = true
                        if (id == "finalize") finalize = true
                    }
                    line.startsWith("@@FAIL|") -> failLine = line
                    line.startsWith("@@DONE|") -> done = true
                }
                if (line.startsWith("@@DONE|final")) break@loop
            }
        } finally {
            if (finished || done) runCatching { session.close() }
            else { runCatching { session.terminate() }; runCatching { session.close() } }
            runCatching { reader.interrupt() }
        }
        if (readerError != null) throw readerError
        val regOk = if (mode == "lateload") finalize else crown
        val ok = !timedOut && readerError == null && done && failLine.isEmpty() && regOk
        val why = when {
            timedOut -> "timeout_${DEADLINE_SEC}s"
            failLine.isNotEmpty() -> failLine.split("|").let { (it.getOrNull(1).orEmpty() + ":" + it.getOrNull(2).orEmpty()) }
            !done -> "no_done"
            !regOk -> if (mode == "lateload") "finalize_unverified" else "crown_unverified"
            else -> ""
        }
        val stage = if (ok) "EK_M6_" + kind.name.removePrefix("EK") + "_OK" else "EK_M6_" + kind.name.removePrefix("EK") + "_FAIL"
        val detail = buildString {
            appendLine("$label mode=$mode ok=$ok why=$why okIds=" + okIds.joinToString(","))
            append(notes.toString())
        }.trim()
        return Outcome(ok, stage, detail)
    }
}
