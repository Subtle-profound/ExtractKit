package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * 9.542: EK-99235（tracefs hist field_var UAF）独立链路。
 * 五写拿 uid0 + selinux permissive → harness cmd 模式在该窗口里跑 99491 那套
 * ksu_stage.sh（App 下发 + 管理器自家 ksud late-load）；成功只认 /proc/modules 里出现
 * kernelsu/ksu/ksud 模块（脚本 module_live），KSU_LOADED 仅用于排查。
 * 装管理器不再走 53361 post.sh，日志里不再有旧 post.sh 的 EK53361_* 前缀。
 *
 * 9.644：KASLR 开箱前置 —— 只有三种 slide 来源之一成立才继续（手动 slideHex /
 * 随包同 token 的 53361 kaslr profile / 本机 kallsyms 锻造 kaslr profile），
 * 否则启动前快速失败为 EK99235_NO_KASLR，不再让 harness 以 SLIDE=auto 空跑。
 */
internal object Ek99235 {

    const val DIR = "/data/local/tmp/ek99235"
    private const val ENGINE_ASSET = "payload/ek99235/ek99235"
    private const val CHAIN_ASSET = "payload/ek99235/ek99235_chain.sh"
    // 拆出来的独立小工具 LTO 布局变、UAF 竞态漂移读不出 report 3，故改回完整引擎。
    private const val KASLR_ENGINE_ASSET = "payload/ek53361/EK-53361"

    private const val SCRIPT = "$DIR/ek99235_chain.sh"
    private const val HARNESS = "$DIR/ek99235"
    private const val PROF = "$DIR/ek99235.profile"
    private const val KASLR_ENGINE = "$DIR/EK-53361"
    private const val KASLR_PROF = "$DIR/kaslrleak.profile"
    private const val LOADER_ASSET = "payload/ek-loader/ek-loader"
    private const val LOADER = "$DIR/ek-loader"
    private const val DEADLINE_SEC = 1800L
    private const val EOF = "<<ek99235-eof>>"

    /** reader 线程的收尾信号：与脚本行分开，避免把脚本的 EOF 行与 reader 自身 EOF/异常混淆。 */
    private class ReaderDone(val error: Throwable?)

    private fun asset(ctx: Context, name: String): ByteArray? =
        runCatching { ctx.assets.open(name).use { it.readBytes() } }.getOrNull()

    suspend fun run(
        ctx: Context,
        managerPkg: String,
        kernel: String,
        log: (String) -> Unit,
        onStage: (String) -> Unit,
        slideHex: String? = null,
        /** ① 推送文件 / ② 执行提权 两段由调用方上屏。 */
        onPhase: ((RunPhase) -> Unit)? = null,
        loaderMode: String = "lateload",
    ): Outcome {
        if (managerPkg.isBlank())
            return Outcome(false, "EK99235_NO_MANAGER", "没有根管理器包名，装不了 ksud")
        val harness = asset(ctx, ENGINE_ASSET)
            ?: return Outcome(false, "EK99235_NO_ENGINE", "apk 里缺少 $ENGINE_ASSET")
        val chain = asset(ctx, CHAIN_ASSET)
            ?: return Outcome(false, "EK99235_NO_SCRIPT", "apk 里缺少 $CHAIN_ASSET")
        // 9.7xx: 手动 slideHex 时脚本整段 kaslrleak 都不跑（ek99235_chain.sh 只在 SLIDE 为空时
        // 才读 $D/EK-53361 与 kaslrleak.profile），所以引擎二进制不必加载、更不必下发。
        val manualSlide = !slideHex.isNullOrBlank()
        val mode = if (loaderMode == "kopatch") "kopatch" else "lateload"
        val ekLoader: ByteArray? = if (mode == "kopatch") {
            asset(ctx, LOADER_ASSET) ?: return Outcome(false, "EK99235_NO_LOADER", "apk 里缺少 $LOADER_ASSET")
        } else null
        val kaslrEngine: ByteArray? = if (manualSlide && mode != "kopatch") null else
            asset(ctx, KASLR_ENGINE_ASSET)
                ?: return Outcome(false, "EK99235_NO_KASLR", "apk 里缺少 $KASLR_ENGINE_ASSET")

        // 表内用随包 profile；表外必须同时有本机 kallsyms 和标定 BTF 的布局 sidecar，不再套旧默认偏移。
        val hit = Ek99235Table.forKernel(kernel)
        val localKs = runCatching { EkSymsStore.textFor(ctx, kernel) }.getOrNull()
        val generated: String? = if (hit == null) {
            if (localKs == null) {
                return Outcome(
                    false, "EK99235_NO_KERNEL",
                    "99235 内置表有 " + Ek99235Table.ENTRIES.size + " 条 per-build profile，这台（$kernel）不在表内；" +
                        "先在「标定」里导入本机镜像（含 kallsyms 与 BTF），标定成功后会现场生成 7 个链接和 58 个结构键（47 布局字段 + 9 cred 身份槽 + tpf_stride + cred_off）",
                )
            }
            EkProfileForge.forge99235(ctx, kernel, localKs) ?: return Outcome(
                false, "EK99235_NO_KERNEL",
                "本机已标定，但 99235 布局生成失败：需符号表含全部 7 个链接（trace_event_reg/global_trace/…），" +
                    "且标定镜像的 BTF 含 task_struct/cred/trace_event_*/event_trigger_data/hist_trigger_data 等 47 个布局字段，" +
                    "并能解析 9 个 cred 身份槽、tpf_stride 与 cred_off",
            )
        } else null
        val prof: ByteArray
        if (generated != null) {
            prof = generated.toByteArray(Charsets.UTF_8)
        } else {
            val path = Ek99235Table.assetPath(hit!!)
            prof = asset(ctx, path) ?: return Outcome(false, "EK99235_NO_PROFILE", "apk 里缺少 $path")
        }
        val tok = hit?.token ?: Ek99235Table.tokenOf(kernel) ?: "local"

        //   1) 调用者手动 slideHex；
        //   2) 随包同 token 的 53361 KASLR profile；
        //   3) 本机 kallsyms 锻造 53361 kaslr profile（表内表外都先尝试）。
        // 三者都没有就快速失败：不下发、不建目录、不启动 harness，绝不落回 SLIDE=auto。
        val ekHit = Ek53361Table.ENTRIES.firstOrNull { it.token == tok }
        val kmi0 = Ek53361Table.kmiOf(kernel)
        // 手动 slide 时两条来源都用不上：asset 解析与 forge53361（重 CPU 的 BTF/符号锻造）整段跳过。
        val bundledKaslr: ByteArray? =
            if (!manualSlide && ekHit != null) asset(ctx, Ek53361Table.assetPath(ekHit)) else null
        val localKaslr: ByteArray? = if (!manualSlide && bundledKaslr == null && localKs != null) {
            EkProfileForge.forge53361(ctx, kernel, kmi0, localKs)?.toByteArray(Charsets.UTF_8)
        } else null
        val kaslrProf: ByteArray? = bundledKaslr ?: localKaslr
        val gate = kaslrGate(
            kernel = kernel, tok = tok, hit = hit,
            manualSlide = manualSlide,
            bundledKaslr = bundledKaslr != null,
            localForgeSucceeded = localKaslr != null,
            localCalibrated = localKs != null,
        )
        if (gate != null) return gate
        log(
            if (hit != null) "· ek99235: 内核 $kernel → $tok（release ${hit.release}，${Ek99235Table.supportLabel(hit.support)}）"
            else "· ek99235: 内核 $kernel 不在内置表 · 本机标定现场生成 7 链接 + 58 结构键（47 布局字段 + 9 cred 身份槽 + tpf_stride + cred_off）",
        )
        log(
            "· ek99235: slide 来源 = " + when {
                manualSlide -> "手动 slideHex"
                bundledKaslr != null -> "随包 kaslr profile（ek53361 $tok）"
                else -> "本机标定锻造 kaslr profile"
            },
        )

        //   目录里躺着上一轮留下的东西（`chmod: chmod 'slide' to 0777: Operation not permitted`），
        //   递归一碰到它就整条 rc=1 ⇒ 被当成「建不了目录」直接 EK99235_NO_DIR 早退，一个字节都没推。
        //   现在只 chmod 我们自己这两个目录（不带 -R），再逐项验证真的可写；旧日志/中间产物顺手清掉，
        //   清不掉也不算失败（链脚本自己会 rm -f "$D/slide"）。
        val (mk, mkOut) = Shell.exec(
            "mkdir -p $DIR/ksyms 2>/dev/null; chmod 0777 $DIR $DIR/ksyms 2>/dev/null; " +
                "rm -f $DIR/slide $DIR/harness.log $DIR/post.log $DIR/*.log 2>/dev/null; " +
                "if [ -e $DIR/slide ]; then echo EK99235_DIR_BLOCKED=slide; fi; " +
                "test -w $DIR && test -w $DIR/ksyms && echo EK99235_DIR_OK=1",
        )
        if (mk != 0 || !mkOut.contains("EK99235_DIR_OK=1")) {
            // slide 删不掉（别人 owned）时 harness 写不进去，早说一句比让它跑到一半失败强。
            val blocked = if (mkOut.contains("EK99235_DIR_BLOCKED=slide"))
                "残留下不掉的 slide 文件；" else ""
            val (_, why) = Shell.exec("ls -ln $DIR $DIR/ksyms 2>&1; df -h /data 2>/dev/null | tail -n 1")
            return Outcome(false, "EK99235_NO_DIR", "workdir $DIR not writable: " + blocked + why.trim().replace("\n", " | "))
        }
        onPhase?.invoke(RunPhase.PREPARE)
        if (!ManagerAudit.deploy(ctx))
            return Outcome(false, "EK99235_NO_STAGE", "ksu_stage.sh 下发失败（ManagerAudit.deploy）")
        log("· ek99235: 引擎 " + harness.size + " B / profile " + prof.size + " B / 99491 stage 已下发")

        val pushes = mutableListOf(
            Triple(HARNESS, harness, true),
            Triple(PROF, prof, false),
            Triple(SCRIPT, chain, true),
        )
        if (kaslrEngine != null) pushes.add(Triple(KASLR_ENGINE, kaslrEngine, true))
        if (kaslrProf != null) pushes.add(Triple(KASLR_PROF, kaslrProf, false))
        if (ekLoader != null) pushes.add(Triple(LOADER, ekLoader, true))
        // kopatch 必须在 uid0 前把符号表送到设备：ek-loader 读不到被 kptr_restrict 掩掉的 /proc/kallsyms。
        // 表来自共用目录 EkKsyms.ASSET_DIR，本机标定过就优先用本机那份。
        var symsPath: String? = null
        if (mode == "kopatch") {
            val ks = EkKsyms.resolve(ctx, kernel, tok, localKs)
            if (ks != null) {
                val kp = "$DIR/ksyms/" + EkKsyms.fileName(tok)
                pushes.add(Triple(kp, ks, false))
                symsPath = kp
                log("· ek99235: 符号表 " + ks.size + " B -> " + kp + "（kopatch 绑定 ko）")
            } else {
                log("! ek99235: 没有 " + tok + " 的共用符号表，kopatch 会因缺符号失败；先标定本机或切 lateload")
            }
        }
        val ens = Shell.ensureFiles(pushes)
        if (ens.rc != 0) return Outcome(false, "EK99235_PUSH_FAILED", ens.why)
        if (ens.pushed == 0) log("· ek99235: 复用设备上已有的 " + ens.skipped + " 个文件（字节一致，未重推）")
        log("✓ 就位：" + pushes.size + " 个文件（" + DIR + "，本轮新推 " + ens.pushed + "）")

        // 手动 slideHex 走 EK99235_SLIDE 环境变量；否则脚本用已就位的随包/锻造 kaslr profile 跑 kaslrleak。
        // 内核号由 App 直接给出，省掉脚本里 uname -r 的两次 fork（脚本只在缺省时才问）。
        // 这里原先只发 EK99235_RELEASE，等于内核号从来没送到，procfs 受限机型必 exit 78。
        // 过渡期两个都发：老脚本读 EK99235_RELEASE 也不会因此变空。
        val releaseEnv = "CVE99235_RELEASE=" + shellWord(kernel) +
            " EK99235_RELEASE=" + shellWord(kernel) + " "
        val slideEnv = if (manualSlide) releaseEnv + "EK99235_SLIDE=" + shellWord(slideHex) + " " else releaseEnv
        val symsEnv = if (symsPath != null) "EXTRACTKIT_SYMS=" + shellWord(symsPath) + " " else ""
        onPhase?.invoke(RunPhase.EXEC)
        val session = Shell.stream(slideEnv + symsEnv + "EK99235_MGR=" + shellWord(managerPkg) + " EK99235_LOADER=" + mode + " sh $SCRIPT", tracked = true)
            ?: return Outcome(false, "EK99235_NO_SHELL", Shell.error() ?: "UserService 未连接")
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
        }.apply { isDaemon = true; name = "ek99235-reader"; start() }

        var result = ""
        val notes = StringBuilder()
        val deadline = System.currentTimeMillis() + DEADLINE_SEC * 1000L
        var timedOut = false
        var finished = false
        var readerError: Throwable? = null
        try {
            loop@ while (true) {
                // 每轮 poll 前响应协程取消：CancellationException 从这里抛出，不进普通 catch。
                currentCoroutineContext().ensureActive()
                val item = queue.poll(150, TimeUnit.MILLISECONDS)
                if (item == null) {
                    if (System.currentTimeMillis() > deadline) { timedOut = true; break@loop }
                    continue@loop
                }
                if (item is ReaderDone) {
                    readerError = item.error
                    finished = true
                    break@loop
                }
                val line = item as String
                log(line)
                if (line == EOF) { finished = true; break@loop }
                when {
                    line.contains("EK99235_STAGE=") -> onStage(
                        when {
                            line.contains("five_writes") -> "99235 五写提权"
                            line.contains("start") -> "99235 启动"
                            else -> "99235 运行中"
                        },
                    )
                    line.startsWith("EK99235_RESULT=") -> result = line.removePrefix("EK99235_RESULT=")
                    line.startsWith("EK99235_") -> notes.appendLine(line)
                }
            }
        } finally {
            // 正常结束（脚本 EOF 行或 reader 自然 EOF）只 close()；超时/取消/异常一律 terminate() 杀 session。
            if (finished) {
                runCatching { session.close() }
            } else {
                runCatching { session.terminate() }
                runCatching { session.close() }
            }
            runCatching { reader.interrupt() }
        }

        // reader 异常不吞：正常结束标记未到达时原样抛出（其余清理异常仍在 finally 内消化）。
        if (readerError != null) throw readerError

        if (result.isEmpty()) {
            val why = if (timedOut) "timeout after $DEADLINE_SEC s (session terminated)" else "no EK99235_RESULT line"
            return Outcome(false, "EK99235_NO_VERDICT", why + "\n" + LogFmt.tailLines(notes.toString()))
        }
        val layers = ChainVerdict.parse(result)
        // 脚本唯一成功判据是 /proc/modules 的 module_live（成功行不含 root=1），不能用 layers.root
        val ok = layers.ok
        val detail = buildString {
            appendLine("ek99235 verdict: $result")
            append(LogFmt.tailLines(notes.toString()))
        }.trim()
        if (!ok) log("! ek99235: $result")
        // m01283③：脚本只有 why=token，把它带到 stage 上，界面才能说清失败原因。
        val whyTok = layers.why.trim().uppercase().replace('-', '_')
        val stage = if (ok) "EK99235_OK" else if (whyTok.isNotEmpty()) "EK99235_" + whyTok else "EK99235_FAILED"
        return Outcome(
            ok,
            stage,
            detail,
            verify = (listOf("EK99235_MGR=" + layers.mgrState) + notes.toString().lines().filter { it.startsWith("EK99235_") }).takeLast(12),
        )
    }

    /**
     * 纯函数 KASLR 前置门：[run] 在 deploy / mkdir / push / stream 之前调用。
     * 返回 null 表示放行（手动 slide、随包 kaslr profile、或本机锻造 kaslr profile 成功）；
     * 返回 Outcome 即 EK99235_NO_KASLR 快速失败（detail 带 kernel/token 与补救路径）。
     */
    internal fun kaslrGate(
        kernel: String,
        tok: String,
        hit: Ek99235Table.Entry?,
        manualSlide: Boolean,
        bundledKaslr: Boolean,
        localForgeSucceeded: Boolean,
        localCalibrated: Boolean,
    ): Outcome? {
        if (manualSlide || bundledKaslr || localForgeSucceeded) return null
        val why = when {
            hit != null && !hit.bundledKaslr -> "该内置条目没有随包 53361 KASLR profile（kernel 有 99235 profile）"
            hit != null -> "随包 53361 KASLR profile 读不出"
            localCalibrated -> "本机 kallsyms 无法锻造 53361 kaslr profile（缺 worker 锚点符号或 KMI 模板）"
            else -> "内核不在内置表且本机未标定，无法生成 99235/kaslr profile"
        }
        return Outcome(
            false, "EK99235_NO_KASLR",
            "EK99235_NO_KASLR kernel=$kernel token=$tok：$why。" +
                "slide 无来源，未下发文件、未启动 harness（不再回落 SLIDE=auto）。" +
                "需要先在「标定」导入本机镜像做本地标定（kallsyms+BTF 锻造 kaslr profile" +
                (if (hit != null) "；99235 profile 已内置，只缺 kaslr profile" else "；同时锻造 99235 profile") +
                "），或手动传入 slide（slideHex）覆盖。",
        )
    }

    private fun shellWord(v: String): String =
        if (v.all { it.isLetterOrDigit() || it == '.' || it == '_' || it == '-' }) v
        else "'" + v.replace("'", "'\\''") + "'"
}