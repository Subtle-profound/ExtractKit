package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * EK-98260：官方 YuKongA/CVE-2026-98260 timer 暴露 root 窗口（uid=0 + Permissive），
 * 之后只交统一 ek_finalize.sh，由用户选择的 kopatch / lateload 装载器注册管理器。
 * 运行地址全部来自可编辑 profile（随包或本机标定生成），payload 内不再有编译期地址表。
 */
internal object Ek98260Runner {
    const val DIR = "/data/local/tmp/ek98260"
    private const val BUNDLE = "$DIR/bundle"
    private const val WORK = "$DIR/work"
    private const val MGR = "$BUNDLE/mgr"
    const val ASSET = "payload/ek98260"
    private const val DEADLINE_SEC = 1800L
    const val OFFICIAL_REVISION = "ddea8125eeda2dfaf374764ccaf7c45ddc441394"

    internal val BINS = listOf("ek98260", "ek98260prep")
    // 9.763：日志助手直接内嵌在 chain.sh，减少一次推送与一个可被替换的设备侧文件。
    internal val SCRIPTS = listOf("ek98260_chain.sh")
    internal val BUNDLED_NAMES: List<String> get() = BINS + SCRIPTS

    /** 随包 profile 的 release 列表；仅用于展示与测试，不参与运行期校验。 */
    internal val SUPPORTED = listOf(
        "5.15.194-android13-8-gd1cdcc28f0f7",
        "5.15.197-g6cd3806ca286-dirty",
        "6.1.128-android14-11-g52c266270871",
        "6.1.128-android14-11-gdb3dc12cc397",
        "6.1.157-android14-11-g01d7b7f7ad74",
        "6.1.157-android14-11-g08de1e2b38ba",
        "6.1.157-android14-11-g12ec16899c1d",
        "6.1.157-android14-11-g17aaa32c57d4",
        "6.1.157-android14-11-g2646292297b1",
        "6.1.157-android14-11-g3306a328b7be",
        "6.1.157-android14-11-g8ad5c88ab453",
        "6.1.157-android14-11-gaaa383620ebf",
        "6.1.157-android14-11-gce4c681b9fb2",
        "6.1.157-android14-11-gce4e205aeafb",
        "6.1.157-android14-11-geea2a15bc40e",
        "6.1.157-android14-11-maybe-dirty",
        "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
        "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k",
        "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
        "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
        "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
        "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
        "6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
        "6.6.118-android15-8-g893e848657cc-4k",
        "6.6.118-android15-8-ga812a1946391-abogki576098434-4k",
        "6.6.118-android15-8-gf17133276a57-abogki518694926-4k",
        "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
        "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
        "6.6.30-android15-8-ge59d9bc7b81b-4k",
        "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k",
    )

    private data class ManagerSpec(val flavor: String, val candidates: List<String>)
    private fun managerSpec(pkg: String): ManagerSpec = when (pkg) {
        "me.weishu.kernelsu" -> ManagerSpec("kernelsu", listOf("lib/arm64-v8a/libksud.so"))
        "com.sukisu.nova" -> ManagerSpec("nova", listOf("lib/arm64-v8a/librellrckzlc.so", "lib/arm64-v8a/libksud.so"))
        "me.yuki.fina" -> ManagerSpec("fina", listOf("lib/arm64-v8a/libksud.so"))
        else -> ManagerSpec("kernelsu", listOf("lib/arm64-v8a/libksud.so"))
    }

    internal fun profileFor(kind: ChainKind, kernel: String, ctx: Context? = null): String? {
        if (kind != ChainKind.EK98260) return null
        if (ctx != null) return Ek98260Profiles.assetName(kernel).takeIf { Ek98260Profiles.load(ctx, kernel) != null }
        return "ek98260-official".takeIf { kernel in SUPPORTED }
    }

    internal fun symsName(kernel: String): String? {
        // maybe-dirty 的 release 名不含 git token；官方 boot 与 g3cb4124251e1 的完整 kallsyms 已核对为同一内核（selinux_state 等一致）。
        val tok = Regex("-g([0-9a-f]{12})(?:-|$)").find(kernel)?.groupValues?.get(1)
            ?: if (kernel == "6.1.157-android14-11-maybe-dirty") "3cb4124251e1" else return null
        return "ek-g$tok.ksyms"
    }

    private fun asset(ctx: Context, name: String): ByteArray? =
        runCatching { ctx.assets.open(name).use { it.readBytes() } }.getOrNull()

    private fun shellWord(v: String): String =
        if (v.isNotEmpty() && v.all { it.isLetterOrDigit() || it == '.' || it == '_' || it == '-' }) v
        else "'" + v.replace("'", "'\\''") + "'"

    private class ReaderDone(val error: Throwable?)

    suspend fun run(
        ctx: Context, kind: ChainKind, managerPkg: String, kernel: String,
        log: (String) -> Unit, onStage: (String) -> Unit,
        onPhase: ((RunPhase) -> Unit)? = null, loaderMode: String = "kopatch",
    ): Outcome {
        val label = "EK-98260"
        if (kind != ChainKind.EK98260) return Outcome(false, "EK98260_KIND", "Ek98260Runner 仅执行 EK-98260")
        if (managerPkg.isBlank()) return Outcome(false, "EK98260_NO_MANAGER", "没有根管理器包名")
        if (kernel.isBlank()) return Outcome(false, "EK98260_NO_KERNEL", "$label：未读到内核 release")
        val profileBytes = Ek98260Profiles.load(ctx, kernel)
            ?: return Outcome(false, "EK98260_NO_PROFILE", "$label：内核 $kernel 没有可用 profile（请在标定页用该内核 boot 生成并保存，或使用随包 profile）")
        val mode = if (loaderMode == "lateload") "lateload" else "kopatch"
        onPhase?.invoke(RunPhase.PREPARE)
        val pushes = mutableListOf<Triple<String, ByteArray, Boolean>>()
        for (n in BINS) {
            val b = asset(ctx, "$ASSET/bin/$n") ?: return Outcome(false, "EK98260_NO_ASSET", "apk 缺少 payload/ek98260/bin/$n")
            pushes.add(Triple("$BUNDLE/bin/$n", b, true))
        }
        for (n in SCRIPTS) {
            val b = asset(ctx, "$ASSET/scripts/$n") ?: return Outcome(false, "EK98260_NO_ASSET", "apk 缺少 payload/ek98260/scripts/$n")
            pushes.add(Triple("$BUNDLE/scripts/$n", b, n.endsWith(".sh")))
        }
        val sn = symsName(kernel)
            ?: return Outcome(false, "EK98260_NO_SYMS", "$label：没有 $kernel 的全符号表")
        val syms = "$BUNDLE/syms/$sn"
        val symsBytes = EkSymsStore.textFor(ctx, kernel)
            ?: asset(ctx, "payload/ksyms/$sn")
            ?: return Outcome(false, "EK98260_NO_SYMS", "$label：缺少 payload/ksyms/$sn（两条装载路径的装载器清零都需要）")
        pushes.add(Triple(syms, symsBytes, false))
        pushes.add(Triple("$BUNDLE/ek98260.profile", profileBytes, false))
        for ((src, dst) in listOf("payload/ek-loader/ek-loader" to "/data/local/tmp/ekfin/ek-loader", "payload/ek-extractko/ek-extractko" to "/data/local/tmp/ekfin/ek-extractko")) {
            val b = asset(ctx, src) ?: return Outcome(false, "EK98260_NO_ASSET", "apk 缺少 $src")
            pushes.add(Triple(dst, b, true))
        }
        val (mk, mkOut) = Shell.exec(
            "mkdir -p /data/local/tmp/ekfin $BUNDLE/bin $BUNDLE/scripts $BUNDLE/syms $MGR $WORK 2>/dev/null; " +
                "rm -f $MGR/manager.ko $MGR/ksud $MGR/meta 2>/dev/null; chmod 0777 $DIR $BUNDLE $MGR $WORK 2>/dev/null; " +
                "test -w $MGR && test -w $WORK && echo EK98260_DIR_OK=1",
        )
        if (mk != 0 || !mkOut.contains("EK98260_DIR_OK=1"))
            return Outcome(false, "EK98260_NO_DIR", "workdir 不可写: " + mkOut.trim().replace("\n", " | "))
        if (!ManagerAudit.deploy(ctx)) return Outcome(false, "EK98260_NO_STAGE", "ksu_stage.sh / ek_finalize.sh 下发失败")
        val ens = Shell.ensureFiles(pushes)
        if (ens.rc != 0) return Outcome(false, "EK98260_PUSH_FAILED", ens.why)
        log("· $label: 已下发 " + pushes.size + " 个官方 timer 资产（$mode，新推 ${ens.pushed}，复用 ${ens.skipped}）")

        val (prc, pout) = Shell.exec("pm path " + shellWord(managerPkg))
        val apk = pout.lines().map { it.trim() }.firstOrNull { it.startsWith("package:") }?.removePrefix("package:")
            ?: return Outcome(false, "EK98260_NO_APK", "pm path $managerPkg 失败: " + pout.trim().take(200))
        val spec = managerSpec(managerPkg)
        val prepCmd = "BUNDLE=$BUNDLE WORK=$WORK MGR=$MGR " +
            "$BUNDLE/bin/ek98260prep prep " + shellWord(apk) + " $MGR " + shellWord(kernel) + " " +
            shellWord(managerPkg) + " " + shellWord(spec.flavor) + " auto " + spec.candidates.joinToString(" ") { shellWord(it) } +
            " >$WORK/prep.txt 2>&1; echo PREP_RC=\$?; tail -n 25 $WORK/prep.txt"
        val (pr, pre) = Shell.exec(prepCmd)
        log("· $label: ek98260prep rc=$pr flavor=${spec.flavor}\n" + pre.trim())
        val (chk, chkOut) = Shell.exec("test -s $MGR/manager.ko && test -s $MGR/ksud && test -s $MGR/meta && echo EK98260_MGR_OK=1")
        if (!chkOut.contains("EK98260_MGR_OK=1"))
            return Outcome(false, "EK98260_PREP_FAILED", "ek98260prep 没有产出 manager.ko/ksud/meta: " + pre.trim().takeLast(400))

        val script = "$BUNDLE/scripts/ek98260_chain.sh"
        val env = "WORK=$WORK BUNDLE=$BUNDLE MGR=$MGR PKG=" + shellWord(managerPkg) +
            " FLAVOR=" + shellWord(spec.flavor) + " RELEASE=" + shellWord(kernel) + " SYMS=$syms" +
            " EXTRACTKIT_LOADER=$mode EXTRACTKIT_STAGE=/data/local/tmp/extract-kit/ksu_stage.sh" +
            " EXTRACTKIT_FIN_DIR=/data/local/tmp/ekfin EXTRACTKIT_KSUD_PATH=$MGR/ksud" +
            " EXTRACTKIT_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh "
            .let { it + " EXTRACTKIT_98260_PROFILE=$BUNDLE/ek98260.profile " }
        onPhase?.invoke(RunPhase.EXEC)
        val session = Shell.stream(env + "sh $script", tracked = true)
            ?: return Outcome(false, "EK98260_NO_SHELL", Shell.error() ?: "UserService 未连接")
        val queue = LinkedBlockingQueue<Any>()
        val reader = Thread {
            var failure: Throwable? = null
            try {
                java.io.BufferedReader(java.io.InputStreamReader(session.input, Charsets.UTF_8)).use { br ->
                    while (true) { val line = br.readLine() ?: break; queue.put(line) }
                }
            } catch (t: Throwable) { failure = t }
            finally { runCatching { queue.put(ReaderDone(failure)) } }
        }.apply { isDaemon = true; name = "ek98260-reader"; start() }

        val okIds = mutableSetOf<String>()
        var failLine = ""
        var done = false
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
        val regOk = finalize
        val ok = !timedOut && done && failLine.isEmpty() && regOk
        val why = when {
            timedOut -> "timeout_${DEADLINE_SEC}s"
            failLine.isNotEmpty() -> failLine.split("|").let { (it.getOrNull(1).orEmpty() + ":" + it.getOrNull(2).orEmpty()) }
            !done -> "no_done"
            !regOk -> "finalize_unverified"
            else -> ""
        }
        val stage = if (ok) "EK98260_OK" else "EK98260_FAIL"
        val detail = buildString {
            appendLine("$label mode=$mode ok=$ok why=$why okIds=" + okIds.joinToString(","))
            append(notes.toString())
        }.trim()
        return Outcome(ok, stage, detail)
    }
}
