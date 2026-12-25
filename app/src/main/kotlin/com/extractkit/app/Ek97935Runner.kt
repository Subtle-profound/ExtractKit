package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * EK-97935（CVE-2026-97935）：只推所选链的引擎、档案与共用装载资源。
 * 引擎自校验 uid=0/euid=0/enforce=0，随后只调用 EXTRACTKIT_FINALIZE_SH。
 * 引擎父进程必须驻留以保持 UAF 后的伪造对象；脚本只转发日志，不装载不注册。
 */
internal object Ek97935Runner {
    const val DIR = "/data/local/tmp/ek97935"
    private const val BUNDLE = "$DIR/bundle"
    private const val WORK = "$DIR/work"
    const val ASSET = "payload/ek97935"
    private const val DEADLINE_SEC = 900L
    // All 30 unique releases unpacked from D:/boot (2 x 5.15, 14 x 6.1, 5 x 6.12, 9 x 6.6).
    // Calibrated only from the matching raw Image + full kallsyms; no on-device validation.
    internal val SUPPORTED = listOf(
        "6.1.157-android14-11-g01d7b7f7ad74",
        "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k",
        "6.1.157-android14-11-g08de1e2b38ba",
        "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
        "6.1.157-android14-11-g12ec16899c1d",
        "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
        "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
        "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
        "6.1.157-android14-11-g17aaa32c57d4",
        "6.1.157-android14-11-g2646292297b1",
        "6.1.157-android14-11-g3306a328b7be",
        "6.1.157-android14-11-maybe-dirty",
        "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k",
        "6.1.128-android14-11-g52c266270871",
        "6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
        "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
        "5.15.197-g6cd3806ca286-dirty",
        "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
        "6.6.118-android15-8-g893e848657cc-4k",
        "6.1.157-android14-11-g8ad5c88ab453",
        "6.6.118-android15-8-ga812a1946391-abogki576098434-4k",
        "6.1.157-android14-11-gaaa383620ebf",
        "6.1.157-android14-11-gce4c681b9fb2",
        "6.1.157-android14-11-gce4e205aeafb",
        "5.15.194-android13-8-gd1cdcc28f0f7",
        "6.1.128-android14-11-gdb3dc12cc397",
        "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
        "6.6.30-android15-8-ge59d9bc7b81b-4k",
        "6.1.157-android14-11-geea2a15bc40e",
        "6.6.118-android15-8-gf17133276a57-abogki518694926-4k",
    )
    private const val MAYBE_RELEASE = "6.1.157-android14-11-maybe-dirty"
    private const val MAYBE_TOKEN = "3cb4124251e1"

    /** Exact release -> the full boot kallsyms table shipped for that build. */
    internal fun tokenFor(kernel: String): String? {
        if (kernel !in SUPPORTED) return null
        if (kernel == MAYBE_RELEASE) return MAYBE_TOKEN
        return Regex("-g([0-9a-f]{12})").find(kernel)?.groupValues?.get(1)
    }

    internal fun profileFor(kind: ChainKind, kernel: String, ctx: Context? = null): String? {
        if (kind != ChainKind.EK97935) return null
        if (ctx != null) return Ek97935Profiles.assetName(kernel).takeIf { Ek97935Profiles.load(ctx, kernel) != null }
        val token = tokenFor(kernel) ?: return null
        return "$ASSET/profiles/ek97935-g$token.profile"
    }

    internal fun symsName(kernel: String): String? {
        tokenFor(kernel)?.let { return "ek-g$it.ksyms" }
        // Locally calibrated builds use the SHA-256-derived profile token; symbols come from EkSymsStore.
        return if (kernel.isNotBlank() && kernel != "?") "ek-g" + Ek97935Profiles.token(kernel) + ".ksyms" else null
    }

    /** Bundled runtime templates: pointer layout (6.x) and numeric fn_num layout (5.15). */
    internal fun template(ctx: Context, pointer: Boolean): String? =
        asset(ctx, "$ASSET/profiles/" + if (pointer) "ek97935-gdf8d34cadbf7.profile" else "ek97935-g6cd3806ca286.profile")?.toString(Charsets.UTF_8)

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
        val label = "EK-97935"
        if (kind != ChainKind.EK97935) return Outcome(false, "EK97935_KIND", "Ek97935Runner 仅执行 EK-97935")
        if (managerPkg.isBlank()) return Outcome(false, "EK97935_NO_MANAGER", "没有根管理器包名")
        val profBytes = Ek97935Profiles.load(ctx, kernel)
            ?: return Outcome(false, "EK97935_NO_PROFILE", "$label：内核 $kernel 没有精确匹配的档案；请先在标定页用该机 boot 生成并保存")
        val symName = symsName(kernel)
            ?: return Outcome(false, "EK97935_NO_SYMS", "$label：内核 $kernel 没有精确匹配的全符号表")
        val engine = asset(ctx, "$ASSET/bin/ek97935")
            ?: return Outcome(false, "EK97935_NO_ASSET", "apk 缺少 payload/ek97935/bin/ek97935")
        val scriptBytes = asset(ctx, "$ASSET/scripts/ek97935_chain.sh")
            ?: return Outcome(false, "EK97935_NO_ASSET", "apk 缺少 payload/ek97935/scripts/ek97935_chain.sh")
        val symsBytes = EkSymsStore.textFor(ctx, kernel)
            ?: asset(ctx, "payload/ksyms/$symName")
            ?: return Outcome(false, "EK97935_NO_SYMS", "$label：缺少本机全符号表和 payload/ksyms/$symName（装载器清零与 kopatch 均需要）")
        val loaders = listOf("payload/ek-loader/ek-loader" to "/data/local/tmp/ekfin/ek-loader", "payload/ek-extractko/ek-extractko" to "/data/local/tmp/ekfin/ek-extractko").map { (src, dst) ->
            val b = asset(ctx, src) ?: return Outcome(false, "EK97935_NO_ASSET", "apk 缺少 $src")
            Triple(dst, b, true)
        }
        val mode = if (loaderMode == "lateload") "lateload" else "kopatch"
        val syms = "$BUNDLE/syms/$symName"
        val pushes = mutableListOf(
            Triple("$BUNDLE/bin/ek97935", engine, true),
            Triple("$BUNDLE/ek97935.profile", profBytes, false),
            Triple("$BUNDLE/scripts/ek97935_chain.sh", scriptBytes, true),
            Triple(syms, symsBytes, false),
        ) + loaders
        onPhase?.invoke(RunPhase.PREPARE)
        val (mk, mkOut) = Shell.exec(
            "mkdir -p /data/local/tmp/ekfin $BUNDLE/bin $BUNDLE/scripts $BUNDLE/syms $WORK 2>/dev/null; " +
                "chmod 0777 $DIR $BUNDLE $WORK 2>/dev/null; test -w $BUNDLE/bin && test -w $WORK && echo EK97935_DIR_OK=1",
        )
        if (mk != 0 || !mkOut.contains("EK97935_DIR_OK=1"))
            return Outcome(false, "EK97935_NO_DIR", "workdir 不可写: " + mkOut.trim().replace("\n", " | "))
        if (!ManagerAudit.deploy(ctx)) return Outcome(false, "EK97935_NO_STAGE", "ksu_stage.sh / ek_finalize.sh 下发失败")
        val ens = Shell.ensureFiles(pushes)
        if (ens.rc != 0) return Outcome(false, "EK97935_PUSH_FAILED", ens.why)
        log("· $label: 已下发所选链 " + pushes.size + " 个文件（引擎、档案、脚本、符号表、共用装载资源；$mode，新推 ${ens.pushed}，复用 ${ens.skipped}）")

        val script = "$BUNDLE/scripts/ek97935_chain.sh"
        val env = "WORK=$WORK BUNDLE=$BUNDLE PKG=" + shellWord(managerPkg) +
            " RELEASE=" + shellWord(kernel) + " SYMS=$syms" +
            " EXTRACTKIT_MGR=" + shellWord(managerPkg) +
            " EXTRACTKIT_LOADER=$mode EXTRACTKIT_STAGE=/data/local/tmp/extract-kit/ksu_stage.sh" +
            " EXTRACTKIT_FIN_DIR=/data/local/tmp/ekfin" +
            " EXTRACTKIT_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh" +
            " EXTRACTKIT_SYMS=$syms "
        onPhase?.invoke(RunPhase.EXEC)
        val session = Shell.stream(env + "sh $script", tracked = true)
            ?: return Outcome(false, "EK97935_NO_SHELL", Shell.error() ?: "UserService 未连接")
        val queue = LinkedBlockingQueue<Any>()
        val reader = Thread {
            var failure: Throwable? = null
            try {
                java.io.BufferedReader(java.io.InputStreamReader(session.input, Charsets.UTF_8)).use { br ->
                    while (true) { val line = br.readLine() ?: break; queue.put(line) }
                }
            } catch (t: Throwable) { failure = t }
            finally { runCatching { queue.put(ReaderDone(failure)) } }
        }.apply { isDaemon = true; name = "ek97935-reader"; start() }

        val notes = StringBuilder()
        var verdictOk = false
        var failWhy = ""
        var finished = false
        var timedOut = false
        var readerError: Throwable? = null
        val deadline = System.currentTimeMillis() + DEADLINE_SEC * 1000L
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
                if (line.startsWith("EK_FINALIZE=") || line.startsWith("EK97935_")) notes.appendLine(line)
                if (line.matches(Regex("^EK_FINALIZE=OK mode=(kopatch|lateload) mgr=[^ ]+ enforce=1 registered=verified$"))) verdictOk = true
                if (line.startsWith("EK97935_RESULT=FAIL")) failWhy = line.removePrefix("EK97935_RESULT=FAIL why=")
                if (line.startsWith("EK97935_RESULT=OK")) verdictOk = true
                // 引擎 deliberately parked（驻留持有伪造对象）会继承管道，EOF 可能永不到来。
                // 包装脚本的 EK97935_RESULT 是唯一终结行：见到它立刻结束读取并交 RunModel 落定，
                // 关闭本地流不会终止驻留引擎（远端进程独立存活，是否成功由 /proc/modules 或 ksu ready 判定）。
                if (line.startsWith("EK97935_RESULT=")) { finished = true; break@loop }
            }
        } finally {
            if (timedOut) { runCatching { session.terminate() }; runCatching { session.close() } }
            else runCatching { session.close() }
            runCatching { reader.interrupt() }
        }
        if (readerError != null) throw readerError
        val ok = verdictOk && !timedOut && failWhy.isEmpty()
        val why = when {
            timedOut -> "timeout_${DEADLINE_SEC}s"
            failWhy.isNotEmpty() -> failWhy.take(240)
            !verdictOk -> "finalize_unverified"
            else -> ""
        }
        val stage = if (ok) "EK97935_OK" else "EK97935_FAIL"
        val detail = buildString {
            appendLine("$label mode=$mode ok=$ok why=$why")
            append(notes.toString().takeLast(1600))
        }.trim()
        return Outcome(ok, stage, detail)
    }
}
