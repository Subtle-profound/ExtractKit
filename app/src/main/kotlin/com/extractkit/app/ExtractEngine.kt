package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class Env(
    val model: String,
    val device: String,
    val androidRelease: String,
    val kernel: String,
    val selinux: String,
    val uidLine: String,
    val tracefs: Boolean,
    val rawTrace: Boolean,
    val trigger: Boolean,
    val cpus: Int,
    val kernelsu: Boolean,
    val suPath: String,
    val match: KernelTable.Match,
    /** 9.293：shell 通道本身不可用（fork 不出 sh）时的完整原因；null = 通道正常。 */
    val shellError: String? = null,
    /** 9.293：同一时刻服务端自述（uid / 实际 cwd / 实际 sh / fd 数），只在出错时填。 */
    val shellDiag: String? = null,
) {
    fun pretty(): String = buildString {
        appendLine("model    $model / $device")
        appendLine("system   Android $androidRelease")
        appendLine("kernel   ${kernel.substringBefore("-abogki")}")
        appendLine("match    ${match.level} ${match.reason}")
        appendLine("SELinux $selinux")
        appendLine("identity $uidLine")
        appendLine("CPU    $cpus")
        appendLine("tracefs trace=${yn(tracefs)} raw=${yn(rawTrace)} trigger=${yn(trigger)}")
        appendLine("KSU    ${if (kernelsu) "loaded" else "not loaded"}   su=${suPath.ifEmpty { "none" }}")
    }

    private fun yn(b: Boolean) = if (b) "ok" else "n/a"
}


data class Outcome(
    val ok: Boolean,
    val stage: String,
    val detail: String,
    val env: Env? = null,
    val verify: List<String> = emptyList(),
)

class ExtractEngine(
    private val ctx: Context,
    private val log: (String) -> Unit,
    private val onStage: (String) -> Unit,
) {

    /** 9.376: the manager CLI the profile was rewritten to, for holder retries. */
    private var mgrCliPath: String? = null

    /** 9.529: the module name declared by the profile being used (ksu_module_name). */
    private var koName: String? = null

    companion object {
        const val WORK_DIR = "/data/local/tmp/extract-kit"
        private const val KSU_STAGE_OUT = "/data/local/tmp/ksu_stage.out"
        /** 9.328: reference chain binary plus the profile it loads（9.527 起只跑 --mode=tracefs）。 */
        private const val WACOM_BIN = "ek99491tracefs.bin"
        private const val WACOM_PATH = "/data/local/tmp/ek99491tracefs.bin"
        private const val WACOM_SIZE = 131776
        private const val CHAIN_DIR = "/data/local/tmp/ek99491tracefs"
        private const val RUN_LOG = CHAIN_DIR + "/run.log"
        private const val PROFILE_ASSET = "payload/ek99491tracefs/ek99491tracefs-profile-6.6.json"
        /** 9.369: back to the 9.358 payload, so the 105-key JSON profile is back too and
         *  the 24-key key=value document the 9.366 chain wanted is no longer read. */
        private const val SYMS_ASSET = "payload/ek99491tracefs/ek99491tracefs_syms.txt"
        private const val SYMS_SIZE = 7929
        /** 管理器 lib 文件名进入 shell/sed 前只允许这些字符（不含空格、引号、$、反引号、分号等）。 */
        private val SAFE_LIB_NAME = Regex("[A-Za-z0-9._+-]+")
        private const val SYMS_SHA = "1609d7230de634811d032dfc987b0dd1db58869dd2cd1a5bd5fb0b695ebc98e0"
        /**
         * 9.402: ko_patch 的表是按 build 定址的，必须「名字表 x 本 build 的 kallsyms」。
         * 每个 release 一张，落盘名要与 payload 的默认路径一致：<workdir>/ko-syms-<release>.txt。
         *
         * 9.406: 内置只留 6.6.118 这两个 build（g5549 用 SYMS_ASSET，ga812a19 用下面这张）。
         * 其它 release 必须先在应用内标定一次，由 CalibrationModel 现场生成 profile + 表。
         */
        /**
         * 9.406: 每张 ko-syms 表按「内核版本 + g<hash>」定址（payload 的 rel_same_build 判据），
         * 上面这张 SYMS_ASSET 就是 g554929766a0d 的；其余内置 release 在这里查表。
         * 落盘名仍与 payload 默认路径一致：<workdir>/ko-syms-<release>.txt。
         */
        internal val SYMS_BY_RELEASE: Map<String, Triple<String, Int, String>> = mapOf(
            "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
                to Triple(SYMS_ASSET, SYMS_SIZE, SYMS_SHA),
            "6.6.118-android15-8-ga812a1946391-abogki576098434-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-ga812a1946391-abogki576098434-4k.txt", 7477, "fd9374564370b903032cb766a48e8e0a9e022bc5cd6ca9df39af1fac87971ed0"),
            "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k.txt", 7476, "08bfc6fada50665c66b0b47e609bf7a80cbef81877bce942998a5ba8aa003bb9"),
            "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.txt", 7556, "7be92c67d8d5f9327de3bb4973bd8b7827bada33c45302cad3539fe3089384a5"),
            "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.58-android16-6-g142ddad31e60-abogki576095858-4k.txt", 8043, "24d07f0c4592e2e4dad9de3beefbfde9dfadff5c51465651adca1eace8022f88"),
            "6.12.69-android16-6-g5fd39602326e-ab16372235-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.69-android16-6-g5fd39602326e-ab16372235-4k.txt", 7551, "1289cc0769d790d5fcd574f5a3abf7f358e5f97ddf7c3bdad749a562719998a9"),
            "6.1.128-android14-11-g52c266270871"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.128-android14-11-g52c266270871.txt", 7333, "2439053f6597d49009b0839c919ce03255fba695b658c425f46f8d9003156d17"),
            "6.1.157-android14-11-g19a495a97bff"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g19a495a97bff.txt", 7333, "8e5f31e7384a38db75d9adc457ef6fc809b811df4e6673bd1baa7c7e3aab8d32"),
            "6.1.157-android14-11-g8ad5c88ab453"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g8ad5c88ab453.txt", 7333, "4c47d28b438351179fea545892a7f46734c5b744a6cce2ec45729c8b0be8bbfc"),
            // 9.507（m17476）：9.505 加的 6.6.118-g0908354dac1b profile 当时没有配套符号表，
            // WacomSymsCoverageTest 直接报 "no ko-syms table"。名集合沿用 ga812 那张 226 名的表
            // （同一支 6.6 的 99491 载荷，导入名一致），地址全部取自该 build 的 kallsyms，miss=0。
            "6.6.118-android15-8-g0908354dac1b-ab16143355-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-g0908354dac1b-ab16143355-4k.txt", 7472, "e07800ae02bea81084fb0e559b7d02d1d7b538bb13c7c5bc6cf9399e300b1fe1"),
            // 9.513（m18997）：AAK-AN00 6.6.139-g160d27909d27。名集合沿用 6.6.118-g0908354 那张 259 名的表
            // （同一支 99491 载荷，导入名一致），地址全部取自该 build 的 kallsyms，miss=0。
            "6.6.139-android15-8-g160d27909d27-abogki586174352-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.139-android15-8-g160d27909d27-abogki586174352-4k.txt", 7477, "78470dca3cb416b770af15a30de5c50bb169a01b36036fd7092f630a73e578a0"),

            // 9.522（m20377）：boot_a_20261128_203158.img 的内核 6.6.30-g1717db422626，名集合沿用同一张 259 名的表
            "6.6.30-android15-8-g1717db422626-abogki388572729-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.30-android15-8-g1717db422626-abogki388572729-4k.txt", 7476, "f2d06efec3055608ab1372623146942ec2bc0a7a526a697c2e604f9c0373aed7"),            // 9.514（m19178）：boot (6).img 6.1.128-gdb3dc12cc397。名集合取自管理器 6.1.166-dirty.ko
            // 的 261 个 UND 导入（与 g19a/g8ad5 同支），地址全部取自该 build 的 kallsyms，miss=0。
            "6.1.128-android14-11-gdb3dc12cc397"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.128-android14-11-gdb3dc12cc397.txt", 8601, "7597735526451426920279bbda359146499ac71bde6c3d06959fe4115a588fa0"),
            // 9.523（m20582）：boot荣耀gt 112sp3.img 的 6.1.157-g08de1e2b38ba；223 个导入名 × 本机 kallsyms 全命中。
            "6.1.157-android14-11-g08de1e2b38ba"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g08de1e2b38ba.txt", 7333, "b05ae89fc350f70bb912f03fa3a77dbd1131d06ceefd86107d3fbaf443fea4b2"),
            // 9.525（m20926）：stock_boot_b.img 的 6.1.157-g2646292297b1；223 个导入名 × 该镜像 kallsyms
            // 全命中（miss=0），名集合沿用同支 6.1 的 223 名表。
            "6.1.157-android14-11-g2646292297b1"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g2646292297b1.txt", 7333, "088799f77b32629425bfda6bc030104f868bb2612f6b94316f8c2258944bbc89"),
            // 9.527（m21649）：6.1.157-g19a495a97bff 之后第一颗走 tracefs 单支的 6.1 内核。
            // 名集合 = gdb3dc12cc397 的 261 名 ∪ g8ad5c88ab453 的 223 名（并集 263 行，多出的
            // 40 个在本镜像 kallsyms 里全命中），地址全部取自该 build 的 kallsyms，miss=0。
            "6.1.157-android14-11-gaaa383620ebf"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-gaaa383620ebf.txt", 8658, "50299d34e26b4e6e0630dd5879e82aab2adc632d5c880b46a8e5d86d58f0195e"),
            // 9.530（m23444）：boot (7).img 的 6.1.157-android14-11-g3306a328b7be。名集合沿用同支 6.1 的
            // 223 名表（与 g8ad5/g264/g08de 同一份 99491 载荷，导入名一致），地址全部取自该 build 的
            // kallsyms，miss=0。
            "6.1.157-android14-11-g3306a328b7be"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g3306a328b7be.txt", 7333, "ffc5d601bc3b7ffdf2d13133b521955b8ad77784536adca773d391b645eaf66f"),
            // 9.587: boot_v970887.img 的 6.1.157-g17aaa32c57d4；223 名表地址取该镜像 kallsyms，miss=0。
            "6.1.157-android14-11-g17aaa32c57d4"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g17aaa32c57d4.txt", 7333, "4c1734dff61ce51fef1439fd7a507ae82c91ba9ce77126aaffb5b3484f4b5ab8"),
            // 9.534（m25143）：boot (8).img 的 6.1.157-android14-11-maybe-dirty（banner 无 build token，
            // 靠 RelMatch.same 全串匹配）。名集合沿用同支 6.1 的 223 名表，地址全部取自该 build 的
            // kallsyms，miss=0。
            "6.1.157-android14-11-maybe-dirty"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-maybe-dirty.txt", 7331, "4aae32ea97f18b9dc77c35bb71e577c61fbc11bc9b8e6e53f4351eb96df69a4a"),
        )
        private const val FALLBACK_PROFILE_PATH = "/data/local/tmp/ek99491tracefs-profile.json"
        private const val FALLBACK_CHAIN_DIR = "/data/local/tmp/ek99491tracefs-work"
        private const val PROFILE_SIZE = 3162
        private const val STAGE_DONE = "/data/local/tmp/ek99491tracefs.stage.done"
        // 9.376: a failed run leaves a uid=0 service holder behind these files.
        /** 9.300：payload 在 slide 不对齐（预设与内核不匹配）时写的自证文件。 */
        private const val WACOM_PRESET = "/data/local/tmp/ek99491tracefs.preset"

        /**
         * 9.293：boot_id 必须是标准 uuid 才算数。
         *
         * 9.104 那代把 `Shell.exec(...).second.trim()` 直接当 boot_id，命令失败时拿到的是
         * 异常文本（日志里那句 `boot_id=java.io.`），还被写进 last_ok_boot —— 下次开机
         * 既不能判重也可能误判。这里只接受真 uuid，其余一律当「读不到」。
         */
        fun bootIdOf(raw: String): String =
            if (raw.trim().matches(Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")))
                raw.trim() else ""

        /**
         * 9.384：不经过 Shizuku 也能读到本次开机的 boot_id。
         *
         * /proc/sys/kernel/random/boot_id 是 0444，普通应用进程直接可读；shell 通道挂掉
         * （Shizuku 没启动 / 授权被撤）时拿到它，才能把「这次开机已经提权成功」显示出来，
         * 而不是一直停在「未检测到 Shizuku」。
         */
        fun localBootId(): String = try {
            bootIdOf(java.io.File("/proc/sys/kernel/random/boot_id").readText())
        } catch (t: Throwable) {
            ""
        }

        /** 9.292：root 子进程（payload 的 uid=0 执行口）回写的证据文件，App 以 uid=2000 读回。 */
        private const val ROOT_UID_FILE = "/data/local/tmp/extract-kit/root_uid"
        private const val KSU_PARAMS_FILE = "/data/local/tmp/extract-kit/ksu_params"

        /** 单引号安全包裹（payload 的 sh -c 与我们的 UserService 都吃这一套）。 */
        internal fun quoteArg(s: String): String = "'" + s.replace("'", "'\\''") + "'"
        private const val EOF = "\u0000__EOF__"
    }

    // ---------------------------------------------------------------- 连接层

    suspend fun ensureShell(): Boolean = withContext(Dispatchers.IO) {
        if (Shell.connected()) return@withContext true
        onStage("connect Shizuku UserService")
        // 9.286: report progress each attempt so the UI never sits still
        val ok = Shell.connect(ctx, onProgress = { log(it) })
        if (!ok) {
            log("! shell connect failed: ${Shell.error() ?: "unknown"}")
            log("· on the phone: Shizuku running (started via wireless debugging), app authorized,")
            log("  HONOR battery settings allow background start")
        }
        ok
    }

    // ---------------------------------------------------------------- 环境探测

    /**
     * 一次性把环境探完：11 条命令合并成 1 次 shell 往返。
     * 原来每条都走一次 binder + fork sh，冷启动要多花 0.5~1.5 秒。
     */
    suspend fun probe(): Env = withContext(Dispatchers.IO) {
        val script = buildString {
            append("echo M=$(getprop ro.product.model); ")
            append("echo D=$(getprop ro.product.device); ")
            append("echo A=$(getprop ro.build.version.release); ")
            append("echo K=$(uname -r); ")
            append("echo S=$(getenforce); ")
            append("echo U=$(id); ")
            append("echo T=$([ -w /sys/kernel/tracing/trace ] && echo 1 || echo 0); ")
            append("echo R=$([ -r /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw ] && echo 1 || echo 0); ")
            append("echo G=$([ -w /sys/kernel/tracing/events/kmem/rss_stat/trigger ] && echo 1 || echo 0); ")
            append("echo C=$(grep -c ^processor /proc/cpuinfo); ")
            append("echo KS=$(grep -cE '^(kernelsu|ksu|kernelsu_lkm) ' /proc/modules 2>/dev/null); ")
            append("echo SU=$(command -v su)")
        }
        // 9.293：probe 是整条链的第一条命令，它拿空输出就说明 shell 通道本身废了。
        // 以前这里直接 .second 解析，把「fork sh 失败」当成「tracefs 不可写」。
        val (probeCode, probeOut) = Shell.exec(script)
        val spawnText = Shell.lastExecErrorText()
        val shellError = if (probeOut.isBlank()) {
            ShellFailure.summary(spawnText ?: ("probe produced no output (exit=" + probeCode + ")"))
        } else null
        val diagText = if (shellError != null) Shell.diag() else null
        if (shellError != null) {
            log("! shell: " + ShellFailure.kind(spawnText ?: "") + ": " + shellError)
            log("· shell diag: " + (diagText ?: "?"))
        }
        val kv = probeOut.lineSequence()
            .mapNotNull { line ->
                val i = line.indexOf('=')
                if (i <= 0) null else line.substring(0, i).trim() to line.substring(i + 1).trim()
            }
            .toMap()

        fun v(k: String) = kv[k].orEmpty()
        val kernel = v("K")
        Env(
            model = v("M"),
            device = v("D"),
            androidRelease = v("A"),
            kernel = kernel,
            selinux = v("S").ifEmpty { "?" },
            uidLine = shortId(v("U")),
            tracefs = v("T") == "1",
            rawTrace = v("R") == "1",
            trigger = v("G") == "1",
            cpus = v("C").toIntOrNull() ?: 0,
            kernelsu = v("KS").toIntOrNull()?.let { it > 0 } ?: false,
            suPath = v("SU"),
            match = KernelTable.match(kernel),
            shellError = shellError,
            shellDiag = diagText,
        )
    }

    private fun one(cmd: String): String = Shell.exec(cmd).second.trim()

    /** `id` 输出里的 groups 又长又没用，只留 uid/gid 和 SELinux 上下文 */
    private fun shortId(raw: String): String {
        if (raw.isBlank()) return "?"
        val uid = Regex("""uid=(\d+\([^)]*\))""").find(raw)?.groupValues?.get(1) ?: "?"
        val gid = Regex("""gid=(\d+\([^)]*\))""").find(raw)?.groupValues?.get(1) ?: "?"
        val ctx = Regex("""context=(\S+)""").find(raw)?.groupValues?.get(1) ?: "?"
        return "uid=$uid gid=$gid\n         context=$ctx"
    }

    private fun ok(cmd: String): Boolean = Shell.exec(cmd).first == 0

    // ------------------------------------------------------------------ 部署

    /** 9.643: 恢复执行位并验证；失败时把 -x 结果与 ls -ldZ 写进日志，不靠猜测。 */
    private fun ensureExecutable(path: String): PayloadExecProbe.Status {
        val (_, out) = Shell.exec(PayloadExecProbe.repairCommand(path))
        val status = PayloadExecProbe.parse(out)
        if (!status.executable) log("! payload exec check failed: " + PayloadExecProbe.failureHint(status))
        return status
    }

    suspend fun deploy(payloads: List<Payload>): Boolean = withContext(Dispatchers.IO) {
        var allOk = true
        log("prepare dir $WORK_DIR")
        Shell.exec("mkdir -p $WORK_DIR 2>&1")
        for (p in payloads) {
            val bytes = runCatching { ctx.assets.open(p.asset).use { it.readBytes() } }.getOrNull()
            if (bytes == null) {
                log("! read assets/${p.asset} failed")
                allOk = false
                continue
            }
            val path = "$WORK_DIR/${p.name}"
            val remote = Shell.exec("sha256sum $path 2>/dev/null").second.trim().substringBefore(' ')
            if (remote.equals(p.sha256, ignoreCase = true)) {
                log("· ${p.name} up to date (sha256 match)")
                // 9.643: hash 只证明内容；旧包可能漏掉 chmod，不能因为内容没变就跳过执行检查。
                val health = ensureExecutable(path)
                if (health.executable) {
                    log("✓ exec ok (${health.stat})")
                    continue
                }
                log("! cached payload not executable; redeploying (${PayloadExecProbe.failureHint(health)})")
            }
            log("push ${p.name}  (${bytes.size} B) -> $path")
            // 9.295：不再写 .new 再 mv。9.294 真机就是死在这一步 —— pushFile 返回 0，
            // 但设备上没有 .new 文件，mv 只能说 "No such file or directory"，整条链停摆。
            // ETXTBSY 的正确规避是 unlink（unlink 对被执行的 inode 是允许的，只有
            // open(O_TRUNC) 才被拒），所以先 rm 再直写同一路径。
            Shell.exec("rm -f $path 2>/dev/null")
            var (code, out) = Shell.pushFile(path, bytes)
            log("· push step: ${Shell.lastPushInfo ?: "?"}")
            if (code != 0) {
                // 9.295：一次重试（pushFile 内部已重试两次）；重试前把残块清掉。
                log("! push failed exit=$code ${out.trim()}; retry once")
                Shell.exec("rm -f $path 2>/dev/null")
                val again = Shell.pushFile(path, bytes)
                code = again.first
                out = again.second
                log("· push step: ${Shell.lastPushInfo ?: "?"}")
            }
            if (code == 0) {
                val onDev = Shell.exec("wc -c < $path 2>/dev/null").second.trim().toLongOrNull()
                if (onDev != bytes.size.toLong()) {
                    log("! PUSH_SIZE_MISMATCH: want ${bytes.size} B, device has ${onDev ?: -1} B")
                    code = 1
                    out = "size mismatch"
                } else {
                    log("· on device: $onDev B")
                }
            }
            if (code != 0) {
                log("! push failed exit=$code ${out.trim()}")
                allOk = false
                continue
            }
            val sha = Shell.exec("sha256sum $path 2>/dev/null").second.trim().substringBefore(' ')
            var contentOk = true
            if (sha.length == 64) {
                if (sha.equals(p.sha256, ignoreCase = true)) {
                    log("✓ sha256 ok")
                } else {
                    log("! sha256 mismatch\n    want ${p.sha256}\n    got  $sha")
                    allOk = false
                    contentOk = false
                }
            } else {
                log("· device has no sha256sum; skip verify")
            }
            if (!contentOk) continue
            val health = ensureExecutable(path)
            if (health.executable) {
                log("✓ exec ok (${health.stat})")
            } else {
                log("! payload deployed but not executable: " + PayloadExecProbe.failureHint(health) + "; aborted (not running a binary that cannot start)")
                allOk = false
            }
        }

        // device.cfg：本机标定过的优先，其次用内置 profile（同内核设备开箱即用）
        val cfgBytes = ConfigGen.cfgBytesForCurrentKernel(ctx)
        val target = "$WORK_DIR/device.cfg"
        if (cfgBytes != null) {
            // cfg 是这一轮提权的输入：先清旧文件再推，推不上就整轮部署失败，不能带着旧 cfg 继续。
            Shell.exec("rm -f $target 2>/dev/null")
            val (code, out) = Shell.pushFile(target, cfgBytes, executable = false)
            // 9.182：把用的是哪一档说清楚（内置表的 name / release），否则「内置表到底有没有生效」
            // 只能靠日志里那句「来源：内置 profile」猜。
            val curRelease = System.getProperty("os.version").orEmpty()
            // 只有当前内核真的命中内置表时才把它写成来源；否则 device.cfg 来自本机标定/设备 profile。
            val builtin = ConfigGen.profileFor(curRelease)
                ?.takeIf { ConfigGen.sameKernel(it.release, curRelease) }
            // 9.296：出处（boot.img/Image dump 的 sha256 前 8 位）也写进日志，方便回溯到底是哪份固件标定的
            val origin = builtin?.bootSha256?.take(8).orEmpty()
            val src = if (builtin != null) {
                "builtin profile ${builtin.name} / ${builtin.release}" + if (origin.isEmpty()) "" else " / boot=$origin"
            } else "local calibration / device profile"
            if (code == 0) {
                log("✓ device.cfg pushed (${cfgBytes.size} B, src=$src)")
            } else {
                Shell.exec("rm -f $target 2>/dev/null")
                log("! device.cfg push failed: ${out.trim()}; aborted (cfg is required)")
                allOk = false
            }
        } else {
            // 9.668: 没有可用 cfg 时必须删掉上一轮残留的 device.cfg，否则 payload 会读到旧标定。
            Shell.exec("rm -f $target 2>/dev/null")
            log("· no matching device.cfg; payload uses builtin constants")
        }
        allOk
    }

    /**
     * 单步模式直接跑；steps 非空时按顺序串起来，任一步不通过就中止 ——
     * 这样"自检不过还硬上主链"这种事不会发生。
     */
    suspend fun run(
        mode: Mode,
        allowUnmatched: Boolean,
        onStageUpdate: (String) -> Unit = onStage,
        managerPkg: String? = null,
        safeMode: Boolean = false,
        slideHex: String? = null,
        pfnBaseHex: String? = null,
    ): Outcome = withContext(Dispatchers.IO) {
        // 记住开跑前是否已经有 root：用来区分「这次拿到的」和「本来就有」。
        val rootAtStart = runCatching { hasRootNow() }.getOrDefault(false)
        if (mode.steps.isEmpty()) {
            // 单步模式也要走 App 下发的 late-load 脚本（9.199）
            val singleStage = if (ManagerAudit.deploy(ctx)) ManagerAudit.SCRIPT else null
            return@withContext runSingle(
                mode, allowUnmatched, onStageUpdate, managerPkg, safeMode, slideHex, pfnBaseHex,
                singleStage,
            )
        }
        // 同一次开机只允许成功一次：UAF 是一次性资源，成功后再跑等于对已释放的槽位再写一遍。
        // 用内核自己给的 boot_id 判断，而不是我们的时间戳——重启后 boot_id 一定会变。
        val bootIdRaw = if (ensureShell()) {
            Shell.exec("cat /proc/sys/kernel/random/boot_id 2>/dev/null").second.trim()
        } else ""
        val bootId = bootIdOf(bootIdRaw)
        if (bootIdRaw.isNotEmpty() && bootId.isEmpty()) {
            log("[guard] boot_id=? (unreadable: " + ShellFailure.summary(bootIdRaw, 120) + ")")
        }
        val prefs = ctx.getSharedPreferences("run", android.content.Context.MODE_PRIVATE)
        val lastOkBoot = prefs.getString("last_ok_boot", null)
        if (bootId.isNotEmpty() && bootId == lastOkBoot) {
            log("[guard] already succeeded this boot (boot_id=${bootId.take(8)}); refuse repeat run")
            return@withContext Outcome(
                false, "SAME_BOOT",
                "Already rooted once this boot.\n" +
                    "One run per kernel; a second run writes already-freed objects.\n" +
                    "Reboot to retry; KernelSU reloads after reboot.",
            )
        }
        log("[guard] boot_id=${bootId.take(8).ifEmpty { "?" }} lastOk=${lastOkBoot?.take(8) ?: "none"}")

        // 9.199：late-load 脚本由 App 下发，不再依赖 payload 内嵌的那份。
        // 原因：6.6 钉回 9.192 字节（= 9.104 二进制）后，内嵌脚本是旧的
        // （grep -q ksud，认不出 MapleSU）。改成每次把 assets/stage/ksu_stage.sh
        // 推上去并用 EXTRACTKIT_STAGE 指过去，任何一支 payload 都跑同一份最新脚本。
        val stageScript = if (ManagerAudit.deploy(ctx)) {
            log("· late-load script pushed: ${ManagerAudit.SCRIPT}")
            ManagerAudit.SCRIPT
        } else {
            log("! late-load script push failed; fall back to embedded script")
            null
        }

        // 9.185：真机上主链卡在 base 标定 —— trace 的 raw 读口被 SELinux 拒。
        // EK-CALIB 标定器不依赖那条读口，先用它把 slide 标出来注入 payload。
        var slide = slideHex
        var pfnBase = pfnBaseHex
        val famNow = ReleaseMatrix.familyOf(System.getProperty("os.version"))
        // 6.1 支走 ma 那套「静态符号 + 外部 slide/base」，所以即使 slide 已有，
        // 也要问 EK-CALIB 要一次 page_offset（它同时算 slide 和 linear-map base）。
        // 9.272：EK-CALIB 标定器只在「用户真的选了 EK-CALIB 后端」或「6.1 支必须外部 slide」
        // 时才跑。默认关掉的原因：6.6 支的 payload 自己会从 trace 算 linear-map base
        // （真机日志 [base] candidates=46 votes=300），标定器跑一遍纯属多跑一个
        // perf_event_open，既拖时间又在日志里塞一堆 EK-CALIB 的行，用户会以为选错了链路。
        val backendPrefs = ctx.getSharedPreferences("backend", android.content.Context.MODE_PRIVATE)
        val wantsCalib = backendPrefs.getBoolean("useCALIB", false)
        val wantsWacom = backendPrefs.getBoolean("useEk99491tracefs", false)
        // EK-W1 链自己从 tracefs 泄漏 KASLR，不需要外部标定。
        val needExternalCal = (wantsCalib || famNow == "6.1") && !wantsWacom
        if (needExternalCal && ConfigGen.cfgBytesForCurrentKernel(ctx) != null
            && (slide.isNullOrBlank() || (famNow == "6.1" && pfnBase.isNullOrBlank()))
        ) {
            onStageUpdate("external calibration (CVE-2026-98937)")
            log("---- external calibration: CVE-2026-98937 (base fallback) ----")
            val own = EkCalib.calibrateOwn(ctx) { log(it) }
            if (own != null) {
                slide = own.first
                log("· external calibration: slide=$slide")
                if (own.second.isNotBlank()) {
                    pfnBase = own.second
                    log("· external calibration: page_offset=$pfnBase")
                }
            } else {
                log("· external calibration empty; payload derives base from trace")
            }
        } else {
            log("· external calibration skipped (EK-CALIB backend off; payload derives base itself)")
        }

        val total = mode.steps.size
        var last: Outcome? = null
        for ((index, id) in mode.steps.withIndex()) {
            val step = Modes.byId(id)
            onStageUpdate("[${index + 1}/$total] ${step.id}")
            log("======== step ${index + 1}/$total ${step.id} ========")
            // 9.233：stageScript 必须传下去。runSingle 里 EK_KSU_MODE/EXTRACTKIT_STAGE
            // 都依赖它非空，漏传就退回纯 uid0（真机表现：uid=0 成功但管理器没加载）。
            val out = runSingle(
                step, allowUnmatched, onStageUpdate, managerPkg, safeMode, slide, pfnBase, stageScript,
            )
            last = out
            if (!out.ok) {
                log("! step ${index + 1} failed (${out.stage}); chain aborted")
                // 9.455 (m10301): 被 PARKED / exp.bootid 拦住时说清楚是"本次开机已经试过一次"
                if (out.stage == "WACOM_PARKED_BOOT") {
                    log("! 本次开机已尝试过一次且失败（PARKED 标记 + exp.bootid 都在）；本次开机只允许触发一次，请重启手机后再试")
                }
                return@withContext out.copy(
                    // 9.376: keep the reboot-class code visible to the retry gate in
                    // RunModel ("PARKED" there), which only sees this string.
                    stage = if (out.stage == "WACOM_PARKED_BOOT") "CHAIN_STOP:${step.id}:PARKED" else "CHAIN_STOP:${step.id}",
                    detail = out.detail + "\nchain stopped at step ${index + 1}/$total (${step.id})",
                )
            }
        }
        val done = last ?: Outcome(false, "CHAIN", "empty chain")
        // 只有本轮真的拿到 uid=0（不是开机前就有 root）才记 last_ok_boot。
        if (done.ok && !rootAtStart && bootId.isNotEmpty()) {
            // 9.668: 单步链的成功判据是 uid0；开机级成功记录必须与模型层一致——
            // 只有 ksud/kernelsu 模块真的出现在 /proc/modules 里才落盘，避免把
            // 「拿到 uid0 但模块没加载」记成整次开机已成功。
            val moduleLoaded = observeKsudModule(20_000L) == ModuleObservation.LOADED
            if (moduleLoaded) {
                // 9.384：连同这次用的管理器包名一起记，Shizuku 不在时首页也能点开它。
                prefs.edit()
                    .putString("last_ok_boot", bootId)
                    .putString("last_ok_manager", managerPkg.orEmpty())
                    .apply()
                log("[guard] recorded success for this boot (boot_id=${bootId.take(8)})")
            } else {
                log("[guard] uid0 seen but ksud module not loaded; not recording boot success")
            }
        }
        done
    }

    private suspend fun runSingle(
        mode: Mode,
        allowUnmatched: Boolean,
        onStageUpdate: (String) -> Unit = onStage,
        managerPkg: String? = null,
        safeMode: Boolean = false,
        slideHex: String? = null,
        pfnBaseHex: String? = null,
        stageScript: String? = null,
    ): Outcome = withContext(Dispatchers.IO) {
        // 管理器包名：payload 用它决定 ksud late-load --package-name。
        // 传不进去就会退回编译期默认（com.sukisu.ultra），选别的管理器会「提权成功但没接管」。
        val mgrSafe = RunEnv.sanitizePkg(managerPkg)
        onStageUpdate("connect shell")
        if (!ensureShell()) {
            return@withContext Outcome(
                false, "NO_SHELL",
                "No shell context: ${Shell.error() ?: "Shizuku not running or not authorized"}.\n" +
                    "Start Shizuku on the device and authorize this app.",
            )
        }

        onStageUpdate("env probe")
        val env = probe()
        log("[env] ${env.kernel} / ${env.match.level} / SELinux=${env.selinux}")
        // 9.293：shell 通道废掉时必须报 SHELL_UNAVAILABLE，绝不能滑到 NO_TRACEFS ——
        // 后者会让人以为内核不给 tracefs，从而去改标定/payload，方向完全错了。
        if (env.shellError != null) {
            return@withContext Outcome(
                false, "SHELL_UNAVAILABLE",
                "Shell channel unusable: " + env.shellError + "\n" +
                    "  diag: " + (env.shellDiag ?: "?") + "\n" +
                    "  The UserService could not fork sh (cwd permission/label, sh not executable, or fd exhaustion).\n" +
                    "  9.293 already retries cwd [" + WORK_DIR + ", /data/local/tmp, /] x sh [/system/bin/sh, sh].\n" +
                    "  If it still fails the service ran out of file descriptors - reboot the device and retry.",
                env,
            )
        }
        // 注意：判断「能不能跑」只看有没有对得上这台内核的 device.cfg（内置 profile / 本机标定 / 导入的
        // device.cfg 都算），不能只看内置列表——否则自己标定完的内核会被 ENV_UNMATCHED 挡住。
        log("[cfg] " + ConfigGen.cfgDiagnosis(ctx))
        val hasCfg = ConfigGen.cfgBytesForCurrentKernel(ctx) != null
        // 98260 主链选哪份字节：6.6 / 6.12（仅 profile 表内精确 release）走族内字节，
        // 其余（含 6.1、6.18、表外 6.12）回落通用 UID0；其它链固定 mode.target。
        val kernelFam = ReleaseMatrix.familyOf(env.kernel)
        // 9.654: UID0 链的路由收敛到 Payloads.uidChain：旧白名单命中永远走旧资产；旧表不命中时
        // 唯一例外是精确命中 adaptive release 且本轮确实有 cfg 可发射（hasCfg）。
        // 其它链（mode.target 不是 UID0）固定原目标，完全不经过该函数。
        val pickedPayload = if (mode.target === Payloads.UID0) {
            Payloads.uidChain(kernelFam, env.kernel, hasCfg)
        } else mode.target
        // 只有自己解析 device.cfg 的字节（通用 UID0、6.6 族）才需要 cfg 门；
        // 6.12 旧族常量编死在二进制里不依赖 cfg；9.654 adaptive 候选与通用 UID0 一样必须吃 cfg。
        val armPrefs = ctx.getSharedPreferences("backend", android.content.Context.MODE_PRIVATE)
        // 99491 链走自己的 profile/标定（deployProfile），不消费 device.cfg，不能被 CFG 门提前挡死。
        val wantsWacom = armPrefs.getBoolean("useEk99491tracefs", false)
        val needsCfg = pickedPayload === Payloads.UID0 || pickedPayload.name == "ek98260-6.6" ||
            pickedPayload === Payloads.ADAPTIVE_612
        log("[cfg] gate=hasCfg hasCfg=$hasCfg level=${env.match.level} allow=$allowUnmatched needsCfg=$needsCfg")
        if (!wantsWacom && needsCfg && !hasCfg && !allowUnmatched) {
            return@withContext Outcome(
                false, "NO_CFG",
                """这台内核（${env.kernel}）没有可用的 device.cfg：
${ConfigGen.cfgDiagnosis(ctx)}
payload 只会用编译期常量（6.6.118 那套），在别的内核上跑不通。
去「标定」重新导入本机 boot.img（解析完会自动保存并下发 device.cfg）。""",
                env,
            )
        }
        // 9.156：预检 mode 已下架（见 PayloadCatalog.Modes 注释），这里不再有豁免分支。
        if (!env.tracefs) {
            return@withContext Outcome(
                false, "NO_TRACEFS",
                "tracefs not writable: no k_itimer address or KASLR slide; leak/reclaim cannot proceed.",
                env,
            )
        }

        // 安全模式用 work 目录里的标记文件传给 ksu_stage.sh（env 会被 execve 清掉，文件最稳）
        val safeFlag = "$WORK_DIR/safe_mode"
        Shell.exec(if (safeMode) "mkdir -p $WORK_DIR && touch $safeFlag" else "rm -f $safeFlag")
        if (safeMode) log("· safe mode: on (modules disabled before late-load, restored on success)")

        // 99491 tracefs 链（wacom HID UAF → cred patch），与 EK-53361 并列：
        // 常量按 build 编死，只跑 payload/ek99491tracefs/<已标定 build>，名单外直接拒跑。
        // 9.324：cred 补丁 + AVC permissive 窗口把 uid=0 交给它自己的 root 子进程，模块加载
        // 与管理器注册都在那个进程里完成（in-process finit_module），--exec 只跑 ksu_stage.sh 复核。
        if (wantsWacom) {
            val fam = ReleaseMatrix.familyOf(env.kernel) ?: ""
            // 9.408：不再按家族拦。99491 是全数据驱动的（偏移来自 profile、符号来自
            // ko-syms 表），同一份二进制在 5.10/5.15/6.1/6.6/6.12/6.18 乃至矩阵外的
            // 版本上都能跑；能不能拿到 uid=0 由真机决定，但不会在放行这一层停住。
            val wp = Payloads.wacomFor(fam)
            if (wp == null) {
                log("! wacom chain has no payload at all (asset missing)")
                return@withContext Outcome(false, "WACOM_UNSUPPORTED",
                    "CVE-2026-99491 payload asset is missing from the apk")
            }
            if (!Payloads.WACOM.containsKey(fam)) {
                log("· wacom: family=" + (if (fam.isEmpty()) "matrix-outside" else fam) +
                    " has no dedicated entry; using the shared 99491 payload: " + wp.name)
            }
            // 9.354：三种来源任一命中就放行 —— ① 9.354 起内置的 profile 库（我们离线从真镜像算的），
            // ② 用户自己在「标定」页从本机 boot.img 算出来存下的，③ 9.298 起的旧前缀名单（可执行文件编死常量）。
            val cal = CalibMatch.profileFor(env.kernel, WacomCalibrated.RELEASES)
            val builtin = WacomBuiltin.forKernel(env.kernel)
            val mined = WacomCalibStore.bytesFor(ctx, env.kernel) != null
            if (cal == null && builtin == null && !mined) {
                log("! wacom chain: this kernel has neither a built-in profile nor a calibrated one")
                log("  built-in: " + WacomBuiltin.releases().joinToString(","))
                log("  prefixes: " + WacomCalibrated.RELEASES.sorted().joinToString(","))
                log("  any kernel family can run this chain once calibrated — 标定 > 导入本机固件包,")
                log("  let it derive the 99491 offsets from this boot.img, then press 开始提权 again")
                return@withContext Outcome(false, "WACOM_UNMATCHED",
                    "CVE-2026-99491 needs a profile for this exact kernel; calibrate its boot.img first")
            }
            val src = when {
                mined -> "in-app calibration for " + env.kernel
                builtin != null -> "built-in profile for " + env.kernel
                else -> "calibrated for " + cal
            }
            log("· wacom payload: " + wp.name + " (" + src + "; single pass, stage runs as uid=0)")
            return@withContext runEk99491tracefsChain(wp, env, mgrSafe, onStageUpdate)
        }
        log("· payload: " + pickedPayload.name + (if (Payloads.fam(kernelFam, env.kernel) != null) "（族内字节）" else if (pickedPayload === Payloads.ADAPTIVE_612) "（adaptive 候选）" else "（通用字节）") + "（全族统一，无分支）family=" +
            (kernelFam ?: "out-of-matrix"))


        // 9.135：deploy() 曾在重构里被漏掉，导致设备上一直是旧二进制（日志看不出变化）。
        // 每次执行前都核对/推送，payload 里的 build 标记也会把版本打到日志里。
        if (!deploy(listOf(pickedPayload))) {
            log("! payload deploy failed; aborted (avoid running stale binary)")
            return@withContext Outcome(false, "DEPLOY", "payload deploy failed (see log)")
        }

        // 9.269：perfprobe / honor.map / ko66.ko / insmod 全部退役 —— 六支 payload 现在
        // 都用同一套实现（fake cred + ksu_stage 里的管理器 ksud late-load），不再往设备
        // 推任何链外资产，也不再按族切命令行参数。
        //

        // 9.157：预检不再用于「判断能不能跑」，但这一步必须保留 —— 它有副作用。
        // payload 的 trace_start 会把能挂的 tracefs 事件写 enable=1，而这个状态跨进程保留：
        // 9.155 的主链日志里就有 `[trace] /events/kmem/rss_stat: kmem_cache_alloc already armed`，
        // 说明上一轮 check 已经替主链挂好了。9.156 删掉 check 后主链要冷启动自己挂事件，
        // 本机 SELinux 把 8 个 direct enable 全拒（errno=13）挂不上，plant 之后的回收就落在
        // 没有被验证过的页上 -> panic。所以这里仍然先跑一次 check，但只写日志，不决定去留。
        if (pickedPayload.name.startsWith("ek98260")) {
            val warmArgs = "check"
            val warmMarkers = listOf("[check] READY")
            onStageUpdate("warm ${pickedPayload.name} check")
            log("---- warm-up: ${pickedPayload.name} ${warmArgs.trim()} (arms tracefs events only) ----")
            val warm = stream(
                cmd = RunEnv.command(
                    WORK_DIR, pickedPayload.name, warmArgs, managerPkg, slideHex, pfnBaseHex, stageScript,
                ),
                markers = warmMarkers,
                timeoutSec = 150,
                persistOnSuccess = false,
                onStageUpdate = onStageUpdate,
            )
            // 9.643: 126/127 是启动失败，不是可利用性失败；继续跑 main 只会重复同一错误并掩盖根因。
            if (!warm.ok && PayloadExecProbe.isLaunchFailure(warm.exitCode)) {
                val why = "payload launch failed (${warm.reason}); chmod/deploy was verified but exec was denied. " +
                    "Check the exec/stat line in the deploy log (owner, mount noexec, SELinux)."
                log("! $why; stop before main chain")
                return@withContext Outcome(false, "PAYLOAD_EXEC", why, env)
            }
            log(if (warm.ok) "· warm-up done (${warm.marker}); running main chain"
                else "· warm-up not READY (${warm.reason}); continue main chain")
        }
        log("· manager pkg: ${mgrSafe ?: "unset (payload uses com.sukisu.ultra)"}")
        onStageUpdate("run ${pickedPayload.name} ${mode.args.ifEmpty { "(default)" }}")
        log("---- main chain: ${pickedPayload.name} ${mode.args} ----")
        val res = stream(
            cmd = RunEnv.command(
                WORK_DIR, pickedPayload.name, mode.args, managerPkg, slideHex, pfnBaseHex, stageScript,
            ),
            markers = if (pickedPayload.name == "ek98260-6.6") listOf(Verdict.MARKER_CHILD_UID0) else mode.successMarkers,
            timeoutSec = mode.timeoutSec,
            persistOnSuccess = mode.persists,
            onStageUpdate = onStageUpdate,
        )
        when {
            res.ok && mode.persists ->
                log("✓ success marker hit (${res.marker}). Process parked; do not kill, reboot to clean up.")
            res.ok -> log("✓ success marker hit (${res.marker})")
            res.parked -> log("! no root; payload parked (${res.reason})")
            res.timedOut -> log("! timeout (${mode.timeoutSec}s), no success marker")
            else -> log("! no success marker (${res.reason})")
        }
        if (res.ok && mode.persists) {
            // 98260: child report 先到，ksud 在同一驻留进程里继续装载；这里只等模块并记诊断日志，
            // 不作为 Outcome.ok 的依据 —— 最终成功由 RunModel.settleOnModule 读 /proc/modules 裁决。
            onStageUpdate("ksud module after uid0")
            val moduleState = observeKsudModule(20_000L)
            log(when (moduleState) {
                ModuleObservation.LOADED -> "· ksud module present; resident payload left running (not killed)"
                ModuleObservation.ABSENT -> "! uid0 marker seen but ksud module absent after 20s; payload left running (not killed)"
                ModuleObservation.UNKNOWN -> "· uid0 marker seen; /proc/modules unreadable, module state unknown; payload left running (not killed)"
            })
        }

        onStageUpdate("verify result")
        var verify = verify()
        // 本层 Outcome.ok 只表示 extract 层 uid：su -c id 显示 uid=0，或 payload 自报 cred 已改。
        // 标记只说明 payload 自己认为跑完了，不能单独当证据 ——
        // 之前 marker="kernelsu" 被 "kernelsu →（无）" 命中，直接把失败报成成功。
        // 模块是否加载（最终成功）由 RunModel.settleOnModule 另行读 /proc/modules 裁决。
        var rooted = isRooted(verify)
        var tries = 0
        while (!rooted && tries < 4) {
            kotlinx.coroutines.delay(700)
            verify = verify()
            rooted = isRooted(verify)
            tries++
        }
        verify.forEach { log("  $it") }
        // su 不可用但 payload 自报 child uid=0 时，本层也算 rooted（extract 层 cred 已改）：
        // 那种情况是管理器还没给 shell 授权，不是 exploit 没成功（见 Verdict 的注释）；
        // 注意这里只说明 cred 已改，不代表内核模块已加载。
        if (!rooted && Verdict.rooted(verify, res.marker, res.ok)) {
            rooted = true
            log("· su unauthorized, but payload reported child uid=0 (cred changed); extract-layer rooted")
        }
        if (res.ok && !rooted) log("! marker hit without root: fail (marker is not evidence)")

        // fatal（内核异常特征）必须让整轮判失败，否则会误报成功；取 streaming 结果里的标志。
        // 注意：persists 模式 ok 只按本层 rooted 判定，最终成功仍由 RunModel.settleOnModule 裁决。
        val ok = !res.fatal && if (mode.persists) rooted else res.ok
        Outcome(
            ok = ok,
            stage = when {
                ok -> "DONE"
                res.parked -> "PARKED"
                PayloadExecProbe.isLaunchFailure(res.exitCode) -> "PAYLOAD_EXEC"
                else -> "EXPLOIT"
            },
            detail = buildString {
                if (res.ok) appendLine("marker: ${res.marker}" + if (rooted) "" else " (no root, not a success)")
                if (res.timedOut) appendLine("timeout: ${mode.timeoutSec}s")
                if (PayloadExecProbe.isLaunchFailure(res.exitCode)) appendLine("payload could not start (${res.reason}); see DEPLOY/exec diagnostic above")
                appendLine(Verdict.summary(verify, res.marker, res.ok) + if (rooted && !Verdict.suUid0(verify)) " (authorize su in the manager)" else "")
                if (mode.persists && res.ok) appendLine("note: parked process must not be killed; reboot to clean up.")
            },
            env = env,
            verify = verify,
        )
    }

    /**
     * 现在是否已经有 root（不是"能不能跑利用"，而是"su 是否已经可用"）。
     * 用于冷启动时把界面直接显示成"已提权"，而不是永远停在"就绪"。
     */
    suspend fun hasRootNow(): Boolean = withContext(Dispatchers.IO) {
        if (!Shell.connected() && !Shell.connect(ctx)) return@withContext false
        val (code, out) = Shell.exec("su -c id 2>&1")
        code == 0 && out.contains("uid=0")
    }

    /**
     * 9.529：模块名不再写死。99491 链的 profile 用 ksu_module_name 声明它要装的那颗
     * （带不带 .ko 都行，C 侧 ksu_module_alias() 会剥）；App 侧按同一份声明判活，
     * 否则别家构建把模块改名成 ksu / kernelsu_lkm 时这里永远报"没装"。
     */
    private fun koAlias(): String {
        val raw = koName?.trim().orEmpty().ifEmpty { "kernelsu" }
        return if (raw.endsWith(".ko")) raw.dropLast(3) else raw
    }

    /** KSU 模块是否真的加载了 —— 管理器能不能"接管"就看这个。 */
    suspend fun ksuModuleLoaded(): Boolean = withContext(Dispatchers.IO) {
        if (!Shell.connected() && !Shell.connect(ctx)) return@withContext false
        val (_, out) = Shell.exec("grep -c '^" + koAlias() + " ' /proc/modules 2>/dev/null")
        (out.trim().toIntOrNull() ?: 0) > 0
    }



    // ---------------------------------------------------------------- late-load / deploy helpers


    private fun isRooted(verify: List<String>): Boolean =
        verify.firstOrNull { it.startsWith("su \u2192") }?.contains("uid=0") == true

    private fun verify(): List<String> {
        val mods = one("grep '^" + koAlias() + " ' /proc/modules 2>&1")
        val rootSu = Shell.execRoot("id 2>&1")
        val oneShot = one("cat " + ROOT_UID_FILE + " 2>/dev/null") == "0"
        val su = when {
            rootSu.first == 0 && rootSu.second.contains("uid=0") -> rootSu.second.trim()
            rootSu.first != 255 && oneShot -> "uid=0 (payload root-cmd, one-shot)"
            rootSu.first == 255 -> ""
            else -> Shell.exec("su -c id 2>&1").second.trim()
        }
        val mgr = one("cat " + WORK_DIR + "/mgr_registered 2>/dev/null").ifEmpty { "(unregistered)" }
        val ks = mods.split(" ").filter { it.isNotBlank() }.take(3).joinToString(" ").ifEmpty { "(none)" }
        val suId = shortId(su).replace("\n", " ")
        return listOf(
            "id \u2192 " + shortId(one("id")).replace("\n", " "),
            "su \u2192 " + suId,
            "manager \u2192 " + mgr,
            koAlias() + " -> " + ks,
            "getenforce \u2192 " + one("getenforce 2>&1"),
        )
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val d = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(d.size * 2)
        for (b in d) sb.append("%02x".format(b))
        return sb.toString()
    }

    private fun stageEnv(
        mgr: String,
        mgrUid: Int?,
        fallback: Boolean,
        probeOnly: Boolean,
        registerOnly: Boolean,
    ): String = "EXTRACTKIT_MGR=" + mgr +
        (mgrUid?.let { " EXTRACTKIT_MGR_UID=" + it } ?: "") +
        " EXTRACTKIT_DRYRUN=0 EXTRACTKIT_REGISTER_ONLY=" + (if (registerOnly) "1" else "0") +
        " EXTRACTKIT_KO_NAME=" + koAlias() +
        (if (fallback) " EXTRACTKIT_KSUD_FALLBACK=payload" else "") +
        (if (probeOnly) " EXTRACTKIT_PROBE_ONLY=1" else "")

    private fun appVersion(): String = runCatching {
        val pi = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        val code = if (android.os.Build.VERSION.SDK_INT >= 28) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
        pi.versionName + " (code=" + code + ")"
    }.getOrNull() ?: "?"

    private fun managerUid(pkg: String?): Int? = pkg?.let {
        runCatching { ctx.packageManager.getApplicationInfo(it, 0).uid }.getOrNull()
    }

    private fun managerState(mgr: String, reg: String, params: List<String>, uid: Int, exit: String?): String =
        ManagerVerdict.of(mgr, reg, params, uid, exit)

    /** 9.289: what the module actually believes, so a wrong uid is visible in the log. */
    private fun ksuParams(): List<String> {
        val cached = one("cat " + KSU_PARAMS_FILE + " 2>/dev/null")
        if (cached.isNotBlank()) return cached.lineSequence().filter { it.isNotBlank() }.toList()
        // 9.529: the module may not be called kernelsu; ask the profile first, keep ksu as a fallback.
        val live = one(
            "for f in /sys/module/" + koAlias() + "/parameters/* /sys/module/ksu/parameters/*; do " +
                "[ -f \"\$f\" ] && echo \"\$(basename \$f)=\$(cat \$f 2>&1)\"; done 2>/dev/null | head -n 40",
        )
        if (live.isBlank()) return listOf("(no parameters dir: /sys/module/" + koAlias() + "/parameters)")
        return live.lineSequence().filter { it.isNotBlank() }.toList()
    }

    private fun verifyBytes(path: String, wantSize: Int, wantSha: String): Boolean {
        val out = Shell.exec("wc -c < " + path + " 2>/dev/null; sha256sum " + path + " 2>/dev/null").second
        val lines = out.lineSequence().toList()
        val size = lines.getOrNull(0)?.trim()?.takeWhile { it.isDigit() }?.toIntOrNull() ?: -1
        val sha = lines.getOrNull(1)?.trim()?.substringBefore(' ').orEmpty()
        log("\u00b7 " + path + ": size=" + size + " sha256=" + sha)
        return size == wantSize && sha.equals(wantSha, ignoreCase = true)
    }

    private fun assetBytes(asset: String): ByteArray? =
        runCatching { ctx.assets.open(asset).use { it.readBytes() } }.getOrNull()


    private fun pushAssetWithFallback(asset: String, wantSize: Int, wantSha: String, dest: String): String? {
        val bytes = assetBytes(asset)
        if (bytes == null) {
            log("! asset missing: assets/" + asset)
            return null
        }
        if (bytes.size != wantSize || !sha256Hex(bytes).equals(wantSha, ignoreCase = true)) {
            log("! asset mismatch: size=" + bytes.size + " sha256=" + sha256Hex(bytes) + " (want " + wantSize + " / " + wantSha + ")")
            return null
        }
        Shell.exec("rm -f " + dest)
        val pushed = Shell.pushFile(dest, bytes, executable = false)
        if (pushed.first == 0 && verifyBytes(dest, wantSize, wantSha)) return dest
        log("\u00b7 " + dest + ": binder push unusable (rc=" + pushed.first + ", " + pushed.second.trim() + "); one base64 write")
        val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        Shell.exec("echo '" + b64 + "' | base64 -d > " + dest + " 2>/dev/null")
        if (verifyBytes(dest, wantSize, wantSha)) return dest
        log("! " + dest + ": base64 write failed too")
        return null
    }

    private fun pushProfileBytes(dest: String, bytes: ByteArray): String? {
        val want = sha256Hex(bytes)
        Shell.exec("rm -f " + dest)
        val pushed = Shell.pushFile(dest, bytes, executable = false)
        if (pushed.first == 0) {
            val size = one("wc -c < " + dest + " 2>/dev/null").takeWhile { it.isDigit() }
            val sha = one("sha256sum " + dest + " 2>/dev/null").substringBefore(' ')
            if (size == bytes.size.toString() && sha.equals(want, ignoreCase = true)) return dest
            log("! push verify failed on " + dest + " (size=" + size + " sha256=" + sha + ")")
        } else {
            log("! push failed (" + dest + "): " + pushed.second.trim())
        }
        val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        for (p in listOf(dest, FALLBACK_PROFILE_PATH)) {
            val dir = p.substringBeforeLast('/')
            Shell.exec("mkdir -p " + dir + " 2>/dev/null; chmod 0777 " + dir + " 2>/dev/null; rm -f " + p + " 2>/dev/null")
            Shell.exec("echo " + b64 + " | base64 -d > " + p + " 2>/dev/null; echo rc=\$?")
            val size = one("wc -c < " + p + " 2>/dev/null").takeWhile { it.isDigit() }
            val sha = one("sha256sum " + p + " 2>/dev/null").substringBefore(' ')
            log("\u00b7 profile via base64 -> " + p + ": size=" + size + " sha256=" + sha)
            if (size == bytes.size.toString() && sha.equals(want, ignoreCase = true)) return p
        }
        return null
    }

    /** 9.404: the same verify-then-base64 fallback as pushProfileBytes, for non-profile payloads. */
    private fun pushBytesVerified(dest: String, bytes: ByteArray): String? {
        val want = sha256Hex(bytes)
        Shell.exec("rm -f " + dest)
        val pushed = Shell.pushFile(dest, bytes, executable = false)
        if (pushed.first == 0) {
            val size = one("wc -c < " + dest + " 2>/dev/null").takeWhile { it.isDigit() }
            val sha = one("sha256sum " + dest + " 2>/dev/null").substringBefore(' ')
            if (size == bytes.size.toString() && sha.equals(want, ignoreCase = true)) return dest
            log("! push verify failed on " + dest + " (size=" + size + " sha256=" + sha + ")")
        } else {
            log("! push failed (" + dest + "): " + pushed.second.trim())
        }
        val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        Shell.exec("mkdir -p " + dest.substringBeforeLast('/') + " 2>/dev/null; rm -f " + dest + " 2>/dev/null")
        Shell.exec("echo " + b64 + " | base64 -d > " + dest + " 2>/dev/null; echo rc=\$?")
        val size = one("wc -c < " + dest + " 2>/dev/null").takeWhile { it.isDigit() }
        val sha = one("sha256sum " + dest + " 2>/dev/null").substringBefore(' ')
        log("\u00b7 push via base64 -> " + dest + ": size=" + size + " sha256=" + sha)
        return if (size == bytes.size.toString() && sha.equals(want, ignoreCase = true)) dest else null
    }

    private fun pushAndVerify(dest: String, finalPath: String, bytes: ByteArray, want: String): Boolean {
        Shell.exec("rm -f " + dest)
        val pushed = Shell.pushFile(dest, bytes, executable = true)
        log("\u00b7 wacom push step (" + dest + "): " + (Shell.lastPushInfo ?: "?"))
        if (pushed.first != 0) {
            log("! wacom push failed (" + dest + "): " + pushed.second.trim())
            Shell.lastExecErrorText()?.let { log("  [err] " + it.replace("\n", " ")) }
            return false
        }
        Shell.exec("chmod 755 " + dest)
        if (dest != finalPath) Shell.exec("mv -f " + dest + " " + finalPath + " 2>&1")
        val size = one("wc -c < " + finalPath + " 2>/dev/null").takeWhile { it.isDigit() }
        val sha = one("sha256sum " + finalPath + " 2>/dev/null").substringBefore(' ')
        log("\u00b7 pushed " + finalPath + ": size=" + size + " sha256=" + sha)
        if (size != WACOM_SIZE.toString() || !sha.equals(want, ignoreCase = true)) {
            log("! device copy differs from the pinned bytes (want " + WACOM_SIZE + " B / " + want + "); aborted before executing anything")
            return false
        }
        return true
    }

    /** 部署完 wacom 载荷后把设备上的落地情况打出来（路径/权限/存储/id/getenforce）。 */
    private fun probeWacomPath(binPath: String = WACOM_PATH, binName: String = WACOM_BIN) {
        val out = Shell.exec(
            "ls -ld " + binPath + " 2>&1; ls -l " + binPath.substringBeforeLast('/') + "/" +
                binName.substringBefore('.') + "* 2>&1 | head -6; " +
                "df -h /data/local/tmp 2>&1 | tail -1; id 2>&1; getenforce 2>&1",
        ).second
        if (out.isBlank()) {
            log("  [probe] (no output; the shell itself is gone)")
            return
        }
        out.lineSequence().filter { it.isNotBlank() }.forEach { log("  [probe] " + it) }
    }

    private fun deployWacomBinary(
        bytes: ByteArray,
        want: String,
        binPath: String = WACOM_PATH,
        binName: String = WACOM_BIN,
    ): Boolean {
        if (pushAndVerify(binPath, binPath, bytes, want)) return true
        log("\u00b7 wacom deploy: direct write failed; retrying through a staged copy")
        probeWacomPath(binPath, binName)
        if (pushAndVerify(binPath + ".new", binPath, bytes, want)) return true
        log("! WACOM_DEPLOY: direct write and staged write both failed")
        return false
    }

    private fun assetText(asset: String): String? = assetBytes(asset)?.let { String(it, Charsets.UTF_8) }

    /**
     * 9.439: every manager ships the ksud cli under its own .so name (SukiSU Nova hides it in
     * libmyybwmrufk.so, older builds use libksud.so), so neither the name nor the size proves
     * anything. Score every candidate by its ksud traits and take the winner.
     */
    private val CLI_MARKERS = arrayOf(
        "userspace/ksud/src/cli.rs",
        "KernelSU userspace cli",
        "late-load command triggered!",
        "No embedded KernelSU module for KMI",
        "--post-magica",
        "--package-name"
    )

    /** 0 = not the ksud cli; >=1000 = the binary prints the ksud banner for -V. */
    private fun scoreManagerLib(file: String): Pair<Int, String> {
        val probe = one(Ek53361.shSingleQuote(file) + " -V 2>&1 | head -3")
        var score = 0
        if (probe.contains("uapi")) score += 1000
        if (probe.contains("KernelSU")) score += 400
        val args = CLI_MARKERS.joinToString(" ") { "-e '" + it + "'" }
        val hits = one("grep -a -c -F " + args + " " + Ek53361.shSingleQuote(file) + " 2>/dev/null")
            .trim().takeWhile { it.isDigit() }.toIntOrNull() ?: 0
        score += hits * 10
        val ver = probe.lineSequence().firstOrNull { it.isNotBlank() }.orEmpty().trim()
        return score to ver
    }

    private fun patchProfileText(text: String, mgr: String): ByteArray? {
        // 每轮都按当前管理器重新解析 .so，不能沿用上一轮（换包或卸载重装后路径/文件名已变）的缓存。
        mgrCliPath = null
        val pathOut = one("pm path " + Ek53361.shSingleQuote(mgr) + " 2>/dev/null")
        val apk = pathOut.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("package:") }?.removePrefix("package:")
        if (apk.isNullOrBlank()) {
            log("· profile: pm path " + mgr + " gave nothing; keeping libksud.so")
            return null
        }
        val libDir = apk.substringBeforeLast('/') + "/lib"
        for (abi in listOf("arm64", "arm64-v8a")) {
            val abiDir = libDir + "/" + abi
            val ls = one("ls -l " + Ek53361.shSingleQuote(abiDir) + " 2>/dev/null")
            val cands = ls.lineSequence().mapNotNull { line ->
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size < 5) return@mapNotNull null
                val name = parts.last()
                // 文件名会进入 root shell 命令与 sed 表达式：只接受安全字符集，排除空格/引号/元字符。
                if (!name.endsWith(".so") || !SAFE_LIB_NAME.matches(name)) return@mapNotNull null
                val size = parts.getOrNull(4)?.toLongOrNull() ?: return@mapNotNull null
                if (size <= 0) null else (name to size)
            }.distinctBy { it.first }.sortedByDescending { it.second }.toList()
            if (cands.isEmpty()) continue
            var chosen: String? = null
            var chosenScore = -1
            var chosenSize = 0L
            var ver = ""
            for (cand in cands) {
                val (score, banner) = scoreManagerLib(abiDir + "/" + cand.first)
                if (score > 0) log("· profile: " + abi + "/" + cand.first + " score=" + score + " size=" + cand.second)
                if (score > chosenScore || (score == chosenScore && cand.second > chosenSize)) {
                    chosen = cand.first
                    chosenScore = score
                    chosenSize = cand.second
                    ver = banner
                }
            }
            if (chosen == null) continue
            if (chosenScore <= 0) {
                log("· profile: no .so under " + libDir + "/" + abi + " reads like the ksud cli; taking the largest (" + chosen + ")")
            }
            mgrCliPath = abiDir + "/" + chosen
            if (chosen == "libksud.so") continue
            val needle = "lib/" + abi + "/libksud.so"
            if (!text.contains(needle)) continue
            val patched = text.replace(needle, "lib/" + abi + "/" + chosen)
            log("· profile: manager lib " + abi + " -> " + chosen + " [" + ver + "] score=" + chosenScore)
            return patched.toByteArray(Charsets.UTF_8)
        }
        log("· profile: no .so under " + libDir + "; keeping libksud.so")
        return null
    }



    /** 9.331: the chain wants <workdir>/wacom.profile plus <workdir>/ko-syms-<release>.txt. */
    private fun deployProfile(dir: String, kernel: String, mgr: String): String? {
        val base = profileTextFor(kernel)
        if (base == null) {
            log("! PROFILE_DEPLOY: no profile for " + kernel)
            return null
        }
        val patched = patchProfileText(base, mgr)
        val bytes = patched ?: base.toByteArray(Charsets.UTF_8)
        // 9.529: remember the module name this profile declares, so liveness checks and the
        // stage script ask for that exact name instead of a hard-coded "kernelsu".
        koName = Regex("\"ksu_module_name\"\\s*:\\s*\"([^\"]*)\"").find(String(bytes, Charsets.UTF_8))
            ?.groupValues?.get(1)?.takeIf { it.isNotBlank() } ?: "kernelsu"
        log("\u00b7 profile: ksu_module_name=" + koName)
        val prof = pushProfileBytes(dir + "/wacom.profile", bytes)
        if (prof == null) {
            log("! PROFILE_DEPLOY: wacom.profile could not be pushed")
            return null
        }
        if (deploySyms(dir, kernel) == null) {
            log("! SYMS_DEPLOY: ko-syms could not be pushed")
            return null
        }
        return prof
    }

    /** 9.402: calibrated bytes win, then the built-in table, then the packaged asset (release-gated). */
    private fun profileTextFor(kernel: String): String? {
        val cal = WacomCalibStore.bytesFor(ctx, kernel)
        if (cal != null && cal.isNotEmpty()) {
            log("\u00b7 profile: in-app calibration (" + cal.size + " B) for " + kernel)
            return String(cal, Charsets.UTF_8)
        }
        val e = WacomBuiltin.forKernel(kernel)
        if (e != null) {
            val b = WacomBuiltin.bytes(ctx, e)
            if (b != null && b.isNotEmpty()) {
                log("\u00b7 profile: built-in (" + b.size + " B) for " + kernel)
                return String(b, Charsets.UTF_8)
            }
            log("! profile: built-in entry for " + kernel + " could not be read")
        }
        val a = assetText(PROFILE_ASSET)
        if (a != null && a.contains("\"release\"") && a.contains(kernel, ignoreCase = true) && releaseMatches(a, kernel)) {
            log("\u00b7 profile: packaged asset (" + PROFILE_SIZE + " B) for " + kernel)
            return a
        }
        if (a != null) log("! profile: packaged asset declares another release; " + kernel + " has none")
        return null
    }

    /** 内置 profile 资产只在 release 字段与当前内核精确匹配（或 RelMatch 同构建哈希）时才用。 */
    private fun releaseMatches(json: String, kernel: String): Boolean {
        val m = Regex("\"release\"\\s*:\\s*\"([^\"]+)\"").find(json) ?: return false
        return RelMatch.same(m.groupValues[1], kernel)
    }

    /** 9.402: the ko_patch table must match the release inside its own header (validate_syms_header). */
    private fun deploySyms(dir: String, kernel: String): String? {
        // 9.403: one table per release; the header inside each file must equal the running release.
        // 9.404: a table calibration derived from this boot.img wins over the packaged ones.
        val named = dir + "/ko-syms-" + kernel + ".txt"
        val mined = WacomCalibStore.symsFor(ctx, kernel)
        if (mined != null) {
            val p = pushBytesVerified(named, mined)
            if (p != null) {
                pushBytesVerified(dir + "/ko-syms.txt", mined)
                log("\u00b7 syms: in-app calibration (" + mined.size + " B) -> " + named)
                return p
            }
            log("! syms: calibrated table could not be pushed; falling back to the packaged tables")
        }
        // 9.406: the payload's header check compares version + g<hash> only, so a table built for
        // one stamp of a kernel also covers that image rebuilt under another -abogkiNNN stamp.
        val alt = symsTableFor(kernel) ?: run {
            log("! syms: no packaged symbol table for this release; calibrate it to generate ko-syms")
            return null
        }
        val pushed = pushAssetWithFallback(alt.first, alt.second, alt.third, named)
        if (pushed == null) return null
        // keep a release-agnostic copy for older payloads and manual runs
        pushAssetWithFallback(alt.first, alt.second, alt.third, dir + "/ko-syms.txt")
        log("\u00b7 syms: " + alt.first + " (" + alt.second + " B) -> " + named)
        return pushed
    }

    /** 9.406: the table that covers this release, or null when we ship none. */
    private fun symsTableFor(kernel: String): Triple<String, Int, String>? =
        SYMS_BY_RELEASE.entries.firstOrNull { RelMatch.same(it.key, kernel) }?.value
    // ---------------------------------------------------------------- late-load tail

    /**
     * 9.2xx: the late-load half of every chain.
     *
     * Judgement stays single: after the run /proc/modules must carry kernelsu. The log carries
     * three pieces of evidence - the pushed script, the entry state, and the result line.
     * 9.298: externalStage=true means the stage already ran as uid=0 inside the payload child;
     *        here we only collect evidence and judge, we do not re-run (a re-run overwrites it).
     */
    private suspend fun lateLoadTail(
        managerPkg: String?,
        externalStage: Boolean = false,
    ): Boolean {
        var script: String? = if (ManagerAudit.deploy(ctx)) ManagerAudit.SCRIPT else null
        if (script == null) {
            log("! late-load script push failed; retrying once")
            script = if (ManagerAudit.deploy(ctx)) ManagerAudit.SCRIPT else null
        }
        if (script == null) {
            log("! LATE_LOAD_SCRIPT_MISSING: assets/stage/ksu_stage.sh could not be pushed")
            return false
        }
        val stage = script
        log("late-load script: " + stage)
        val scriptSha = one("sha256sum " + stage + " 2>/dev/null | cut -c1-8")
        log("\u00b7 build: " + appVersion() + " stage=" + scriptSha)
        val before = one("grep -c '^" + koAlias() + " ' /proc/modules 2>/dev/null").toIntOrNull() ?: 0
        val mgr = managerPkg ?: "com.sukisu.ultra"
        val mgrUid = managerUid(mgr)
        log(
            "\u00b7 late-load entry: uid=" + one("id -u") +
                " kernelsu_before=" + before + " mgr=" + mgr + "/" + (mgrUid?.toString() ?: "?"),
        )
        var root = if (externalStage) null else Shell.probeRoot()
        log(
            "\u00b7 root channel: " + when {
                externalStage -> "external (stage ran as uid=0 inside the payload child; no resident su)"
                root != null -> root
                else -> "none (no payload su found)"
            },
        )
        val registerOnly = before > 0
        log("late-load register: register_only=" + (if (registerOnly) 1 else 0))
        val bp = ctx.getSharedPreferences("backend", Context.MODE_PRIVATE)
        val fallback = bp.getBoolean("ksudFallback", false)
        val probeOnly = bp.getBoolean("probeOnly", false)
        if (fallback) log("\u00b7 ksud fallback: payload (/data/local/tmp/ksud) allowed for managers without in-package ksud")
        if (probeOnly) log("\u00b7 probe-only: discovery + CLI self-check only; nothing will be registered")
        val stageOut = one("cat " + KSU_STAGE_OUT + " 2>/dev/null")
        var exitLine = Regex("LATE_EXIT=(\\d+)").find(stageOut)?.groupValues?.get(1).orEmpty()
        if (!externalStage && exitLine.isEmpty()) {
            val envLine = stageEnv(mgr, mgrUid, fallback, probeOnly, registerOnly)
            val inner = "rm -f " + KSU_STAGE_OUT + "; " + envLine + " /system/bin/sh " + stage +
                " > " + KSU_STAGE_OUT + " 2>&1; echo LATE_EXIT=\$?"
            val rr = if (root != null) Shell.exec(root + " " + quoteArg(inner)) else Shell.exec(inner)
            val out2 = one("cat " + KSU_STAGE_OUT + " 2>/dev/null")
            exitLine = Regex("LATE_EXIT=(\\d+)").find(out2)?.groupValues?.get(1)
                ?: Regex("LATE_EXIT=(\\d+)").find(rr.second)?.groupValues?.get(1).orEmpty()
        } else if (externalStage) {
            log("\u00b7 stage: skipped re-run (already executed as uid=0 inside the payload child)")
        }
        log("\u00b7 stage exit: " + exitLine.ifEmpty { "?" })
        val lines = one("cat " + KSU_STAGE_OUT + " 2>/dev/null").lineSequence().filter { it.isNotBlank() }.toList()
        lines.take(40).forEach { log("  [stage] " + it) }
        if (lines.size > 200) {
            log("  [stage] ... " + (lines.size - 200) + " lines omitted ...")
            lines.takeLast(160).forEach { log("  [stage] " + it) }
        }
        when (exitLine) {
            "3" -> log("! LATE_NO_ROOT_CHANNEL: manager appid registration needs uid=0 (no root channel after the payload)")
            "4" -> log("! MGR_NO_READ_ACCESS: /data/app unreadable without root; the manager CLI could not be located")
            "5" -> log("! MGR_REGISTER_FAILED: every candidate binary rejected every flag set; see the [ksu] register lines")
            "6" -> log("! MGR_NO_CLI: " + mgr + " shipped no late-load-capable binary; enable the payload-ksud fallback to register it")
        }
        val loaded = (one("grep -c '^" + koAlias() + " ' /proc/modules 2>/dev/null").toIntOrNull() ?: 0) > 0
        val registered = one("cat " + WORK_DIR + "/mgr_registered 2>/dev/null")
        val params = ksuParams()
        params.take(12).forEach { log("  [params] " + it) }
        val resolved = one("grep -F -m1 '[resolve] cli: ' " + KSU_STAGE_OUT + " 2>/dev/null")
        if (resolved.isNotBlank()) log("\u00b7 " + resolved.trim())
        one("grep -F '[resolve] cand ' " + KSU_STAGE_OUT + " 2>/dev/null")
            .lineSequence().filter { it.isNotBlank() }.take(6).forEach { log("\u00b7 " + it.trim()) }
        if (registered.isBlank()) {
            log("! MGR_REGISTER_UNVERIFIED: CLI returned rc=0 but printed no set-manager-appid line")
            log("\u00b7 hint: appid readback unavailable; KernelSU-type managers may cache the appid at boot -> reboot once and reopen " + mgr)
        }
        log(
            "late-load result: kernelsu=" + (if (loaded) 1 else 0) +
                " manager=" + (if (registered.isBlank()) "(unregistered)" else registered) +
                " " + managerState(mgr, registered, params, mgrUid ?: -1, exitLine.ifEmpty { null }),
        )
        if (loaded) {
            // 9.500: only the payload's own ksud restarted the manager so far, and it hardcodes
            // "me.weishu.kernelsu.ui.MainActivity" plus starts it before the driver settles -- that
            // process then keeps a cached "not installed" screen until it dies. Restart it here,
            // once, by the manager's own package and its real launcher Activity.
            log("\u00b7 manager restart: force-stop " + mgr)
            one("am force-stop " + mgr + " 2>&1")
            Thread.sleep(1000)
            val act = one(
                "cmd package resolve-activity --brief -c android.intent.category.LAUNCHER " + mgr +
                    " 2>/dev/null | tail -n 1",
            ).trim()
            val launch = if (act.contains("/")) {
                log("\u00b7 manager launch: resolve " + act)
                Shell.exec("am start -n " + act + " 2>&1")
            } else {
                log("\u00b7 manager launch: fallback pkg " + mgr)
                Shell.exec("monkey -p " + mgr + " -c android.intent.category.LAUNCHER 1 2>&1")
            }
            log("\u00b7 manager launch: rc=" + launch.first)
        }
        return loaded
    }

    // ---------------------------------------------------------------- 9.328 reference chain

    private suspend fun runEk99491tracefsChain(
        wp: Payload,
        env: Env,
        managerPkg: String?,
        onStageUpdate: (String) -> Unit,
    ): Outcome = withContext(Dispatchers.IO) {
        val binName = WACOM_BIN
        val binPath = WACOM_PATH
        val baseDir = CHAIN_DIR
        val fbDir = FALLBACK_CHAIN_DIR
        onStageUpdate("deploy " + wp.name)
        val bytes = assetBytes(wp.asset)
        if (bytes == null) {
            log("! read assets/" + wp.asset + " failed")
            return@withContext Outcome(false, "WACOM_ASSET", "read assets/" + wp.asset + " failed", env)
        }
        log("\u00b7 wacom asset: " + wp.name + " " + bytes.size + " B")
        val sha = sha256Hex(bytes)
        if (bytes.size != WACOM_SIZE || !sha.equals(wp.sha256, ignoreCase = true)) {
            log("! wacom asset mismatch: size=" + bytes.size + " sha256=" + sha)
            log("\u00b7 expected size=" + WACOM_SIZE + " sha256=" + wp.sha256)
            return@withContext Outcome(false, "WACOM_ASSET", "wacom payload asset is not the pinned bytes", env)
        }
        if (!deployWacomBinary(bytes, wp.sha256, binPath, binName)) {
            return@withContext Outcome(false, "WACOM_DEPLOY", binName + " could not be deployed (see log)", env)
        }
        onStageUpdate("prepare chain workdir")
        var chainDir = baseDir
        val isDir = one("ls -ld " + chainDir + " 2>/dev/null")
        if (!isDir.startsWith("d")) {
            Shell.exec("rm -rf " + chainDir + " 2>/dev/null")
            Shell.exec("mkdir -p " + chainDir + " 2>/dev/null; chmod 0777 " + chainDir + " 2>/dev/null")
            val again = one("ls -ld " + chainDir + " 2>/dev/null")
            if (!again.startsWith("d")) {
                log("! chain workdir is not a directory (" + again + "); switching to " + fbDir)
                Shell.exec("mkdir -p " + fbDir + " 2>/dev/null; chmod 0777 " + fbDir + " 2>/dev/null")
                val fbOk = one("ls -ld " + fbDir + " 2>/dev/null")
                if (!fbOk.startsWith("d")) {
                    log("! fallback chain workdir is not a directory (" + fbOk + ")")
                    return@withContext Outcome(false, "WACOM_WORKDIR", "chain workdir and fallback are both unavailable", env)
                }
                chainDir = fbDir
            }
        }
        val runLog = chainDir + "/run.log"
        Shell.exec("rm -f " + runLog)
        log("\u00b7 chain workdir: " + chainDir)
        val mgr = managerPkg ?: "com.sukisu.nova"
        val prof = deployProfile(chainDir, env.kernel, mgr)
        if (prof == null) {
            return@withContext Outcome(false, "WACOM_PROFILE", "wacom.profile could not be deployed", env)
        }
        // 9.527（m21649）：99491 只保留 tracefs 一支。real_cred / no-tracefs 已从面板、标签和这里
        // 一起删掉；旧装机残留的 prefs 值（"real_cred"/"no-tracefs"/空）一律归到 tracefs，
        // 不再让界面选到一条不存在的分支。
        val stored = ctx.getSharedPreferences("backend", Context.MODE_PRIVATE)
            .getString("wacomMode", "tracefs") ?: "tracefs"
        val branch = "tracefs"
        if (stored != branch) log("\u00b7 chain: stored branch " + stored + " retired -> tracefs")
        log("\u00b7 chain: mode=" + branch + " ksu=inline manager=" + mgr +
            " bin=" + binName + " workdir=" + chainDir)
        // 9.437: the manager .so *is* ksud. Run that very file (own name, exec bit staged in
        // the workdir) so the .so's own late-load installs ksud into /data/adb by itself;
        // the profile key ksu_ksud_name is repointed at the .so name, and a "ksud" link is
        // left behind for the legacy name.
        val cliPath = mgrCliPath
        if (cliPath.isNullOrBlank()) {
            log("! chain: manager so path unknown; late-load will not find the manager ksud in " + chainDir)
        } else {
            val so = cliPath.substringAfterLast('/')
            if (!SAFE_LIB_NAME.matches(so)) {
                log("! chain: manager so name has characters unsafe for shell staging; skipped: " + so)
            } else {
                val dest = chainDir + "/" + so
                val qCli = Ek53361.shSingleQuote(cliPath)
                val qDest = Ek53361.shSingleQuote(dest)
                val qLink = Ek53361.shSingleQuote(chainDir + "/ksud")
                val staged = one("rm -f " + Ek53361.shSingleQuote(dest + ".new") + " 2>/dev/null; cp " + qCli + " " + Ek53361.shSingleQuote(dest + ".new") +
                    " 2>&1 && chmod 0755 " + Ek53361.shSingleQuote(dest + ".new") + " 2>&1 && mv -f " + Ek53361.shSingleQuote(dest + ".new") + " " + qDest +
                    " 2>&1 && ln -sf " + Ek53361.shSingleQuote(so) + " " + qLink + " 2>&1 && ls -l " + qDest + " " +
                    qLink + " 2>&1")
                val ls = one("ls -l " + qDest + " " + qLink + " 2>/dev/null")
                if (ls.isBlank()) {
                    log("! chain: staging the manager so failed: " + staged)
                } else {
                    log("\u00b7 chain: so <- " + cliPath)
                    log("\u00b7 chain: so => " + ls)
                }
                val sedExpr = "s/(\"ksu_ksud_name\"[[:space:]]*:[[:space:]]*\")[^\"]*/\\1" + so + "/"
                val rep = one("sed -i -E " + Ek53361.shSingleQuote(sedExpr) + " " + Ek53361.shSingleQuote(prof) + " 2>&1; " +
                    "grep -o " + Ek53361.shSingleQuote("\"ksu_ksud_name\": \"[^\"]*\"") + " " + Ek53361.shSingleQuote(prof) + " 2>/dev/null")
                log("\u00b7 chain: profile -> " + rep.ifBlank { "no response" })
            }
        }
        val chainCmd = "cd /data/local/tmp && exec ./" + binName + " --mode=" + branch + " --ksu" +
            " --workdir " + chainDir + " --profile " + Ek53361.shSingleQuote(prof) + " --ksu-manager " + Ek53361.shSingleQuote(mgr) + " 2>&1 | tee " + Ek53361.shSingleQuote(runLog)
        log("---- ek99491tracefs payload: " + chainCmd)
        onStageUpdate("ek99491tracefs payload (" + branch + " + ksu)")
        val res = stream(
            cmd = chainCmd,
            markers = listOf("[+] ksu ready"),
            timeoutSec = 600,
            persistOnSuccess = false,
            // 只列 payload 二进制里真实存在的失败输出：所有 ksu 失败行是 "[-] ksu: ..."。
            failMarkers = listOf("PARKED", "[-] oracle miss", "[-] ksu: ", "real_cred did not take the forged cred", "already ran a fire run"),
            onStageUpdate = onStageUpdate,
        )
        // 9.650: decide from the line already observed by stream(). The old second
        // root-shell grep was itself a binder call: when the service went away just
        // after the payload armed root, its DeadObjectException was logged as a
        // non-numeric ready count and turned a loaded KSU back into failure.
        // 成功线只由 stream 的最终结果决定：marker 后若超时、被 parked 或出现失败证据都不算 ready。
        val late = res.ok && res.marker == "[+] ksu ready" && res.failed == null && !res.fatal &&
            !res.timedOut && !res.parked
        log("\u00b7 late-load: " + (if (late) "ksu ready -> rooted" else "not ready") +
            " (marker=" + (res.marker ?: "none") + ", reason=" + res.reason + ")")
        val ok = late
        Outcome(
            ok = ok,
            stage = if (ok) "OK" else when {
                res.failed == "PARKED" || res.failed == "already ran a fire run" -> "WACOM_PARKED_BOOT"
                else -> "WACOM_FAILED"
            },
            detail = "chain " + wp.name + " payload_ok=" + res.ok + " late_load=" + late,
            env = env,
            verify = emptyList(),
        )
    }

    // ---------------------------------------------------------------- log streaming

    data class StreamOutcome(
        val ok: Boolean,
        val marker: String?,
        val timedOut: Boolean,
        val reason: String,
        val parked: Boolean = false,
        val fatal: Boolean = false,
        val failed: String? = null,
        val exitCode: Int? = null,
        /** 成功标记命中后有意脱离读取的驻留型 payload；不是失败，也不能被清理。 */
        val leftRunning: Boolean = false,
    )

    /**
     * 9.2xx: stream one command, mirroring every line into the log and watching for markers.
     *
     * 普通 payload：读到 EOF 才算干净结束，成功需要 marker + clean。
     * 9.646 驻留 payload：命中 marker 后只收很短尾部就脱离；远端继续 pause 持有 cred 页，
     * 绝不 close/terminate。只有成功 marker 才有此豁免，失败/普通超时仍回收。
     */
    private suspend fun stream(
        cmd: String,
        markers: List<String>,
        timeoutSec: Long,
        persistOnSuccess: Boolean = false,
        failMarkers: List<String> = emptyList(),
        onStageUpdate: (String) -> Unit = {},
    ): StreamOutcome {
        // 9.644: tracked 会话可被真正终止；每轮循环响应协程取消。
        val session = Shell.stream(cmd, tracked = true)
            ?: return StreamOutcome(false, null, false, Shell.error() ?: "UserService not connected")
        val queue = LinkedBlockingQueue<String>()
        // reader 异常不能伪装成正常 EOF：放在哨兵前缀后的独立字段，主循环据此判失败。
        val readError = java.util.concurrent.atomic.AtomicReference<String?>(null)
        // 9.646: 98260 成功后故意 pause 并持有已改写的 cred 页，EOF 永远不会来。
        // 脱离后 reader 仍持有输入流（不能 close，否则 service 的 write 失败会 destroy 远端），
        // 只把后续行丢弃，避免无限队列增长；管道与线程随这次驻留到重启。
        val detached = java.util.concurrent.atomic.AtomicBoolean(false)
        val reader = Thread {
            try {
                val br = java.io.BufferedReader(
                    java.io.InputStreamReader(session.input, Charsets.UTF_8),
                )
                while (true) {
                    val line = br.readLine() ?: break
                    if (!detached.get()) queue.put(line)
                }
            } catch (t: Throwable) {
                // 服务/流在标记命中后断掉不算干净结束：记录异常，主循环判失败。
                readError.set(t.toString())
            } finally {
                runCatching { queue.put(EOF) }
            }
        }
        reader.isDaemon = true
        reader.name = "extract-reader"
        reader.start()

        val now0 = System.currentTimeMillis()
        var deadline = now0 + timeoutSec * 1000L
        var marker: String? = null
        var failed: String? = null
        var parked = false
        var fatal = false
        var timedOut = false
        var clean = false
        var eof = false
        var exit: Int? = null
        var keepAlive = false
        var lastStageLabel: String? = null
        try {
        while (true) {
            // 每轮 poll 前响应取消：CancellationException 不进普通 catch，由 finally 清理后继续上抛。
            currentCoroutineContext().ensureActive()
            val line = queue.poll(120, TimeUnit.MILLISECONDS)
            val now = System.currentTimeMillis()
            if (line == null) {
                // 成功标记已命中：尾部宽限到点后正常收尾，但远端保持驻留，不等 420s 超时更不 TERMINATE。
                if (keepAlive && !fatal && now >= deadline) {
                    clean = true
                    break
                }
                if (now > deadline) {
                    timedOut = failed == null
                    break
                }
                continue
            }
            if (line == EOF) {
                eof = true
                if (readError.get() != null) {
                    failed = failed ?: ("reader error: " + readError.get())
                    log("!! log reader failed: " + readError.get())
                    clean = false
                } else {
                    clean = true
                }
                break
            }
            if (marker == null || !persistOnSuccess) log(line)
            val hit = StageMap.classify(line)
            if (hit != null) {
                val (nextLabel, label) = StageMap.nextLabel(lastStageLabel, hit.stage)
                lastStageLabel = nextLabel
                if (label != null) onStageUpdate(label)
                if (hit.fatal) {
                    log("!! kernel fault signature (panic/oops) in log; device may reboot")
                    fatal = true
                    break
                }
                if (hit.parked && !parked) {
                    parked = true
                    log("!! payload parked (zombie held): do not kill; reboot to clean up")
                }
            }
            if (marker == null) {
                val m = markers.firstOrNull { line.contains(it) }
                if (m != null) {
                    marker = m
                    if (detachPersistentSuccess(persistOnSuccess, marker)) {
                        keepAlive = true
                        deadline = minOf(deadline, now + PERSIST_SUCCESS_TAIL_MS)
                    }
                }
            }
            // 失败标记与成功标记独立判定：成功行之后的 PARKED / forged cred 等失败证据不能被吞掉。
            if (failed == null) {
                val f = failMarkers.firstOrNull { line.contains(it) }
                if (f != null) {
                    failed = f
                    log("!! payload stopped early (" + f + "); collecting the tail only")
                    deadline = minOf(now + 4000L, deadline)
                }
            }
        }
        // 9.646: exit 必须在 finally 清理前读取（close 后 done 可能尚未 countDown → null）。
        exit = runCatching { session.exitCodeOrNull() }.getOrNull()
        } finally {
            // 驻留成功（包括随后被取消）时 reader 转后台排空并丢弃输出，永不 close 读端或杀远端。
            if (keepAlive) detached.set(true) else runCatching { reader.interrupt() }
            // 9.646: EOF 才关本地；普通超时/取消/异常 terminate 远端；parked 与成功驻留只 LEAVE。
            when (streamEndAction(eof = eof, parked = parked, keepAlive = keepAlive)) {
                StreamEndAction.CLOSE -> try { session.close() } catch (ce: CancellationException) { throw ce } catch (_: Throwable) {}
                StreamEndAction.TERMINATE -> try { session.terminate() } catch (ce: CancellationException) { throw ce } catch (_: Throwable) {}
                StreamEndAction.LEAVE -> Unit
            }
        }
        val reason = when {
            fatal -> "kernel fault (panic/oops); device may reboot"
            parked -> "parked: writes abandoned, reboot to clean up"
            failed != null -> "payload failed: " + failed
            keepAlive && !eof && clean -> "persistent payload left running after success marker"
            timedOut -> "timeout " + timeoutSec + "s"
            exit != null -> "exit=" + exit
            clean -> "output ended"
            else -> "read interrupted"
        }
        return StreamOutcome(
            streamOutcomeOk(marker, clean, failed, fatal, parked), marker, timedOut, reason, parked, fatal, failed, exit,
            leftRunning = keepAlive && clean && !eof,
        )
    }
}
