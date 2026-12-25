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
    /**
     * 一次流里最多写多少行日志。链/载荷的正常输出是几百行，20k 只是防病态刷屏的闸门，
     * 到量后仍继续判标记，只停日志并明确告诉用户停了。
     */
    private val maxStreamLogLines = 20_000

    /**
     * 阶段标题去重的游标（logspec P0-1）。以前它是 stream() 的局部变量，warm-up 与主链是两次
     * 独立调用，所以每换一次流状态栏就从 [1/10] 重打，阶段号看起来在倒退。提成实例字段后，
     * 同一次提权内阶段号只前进。
     */
    private var stageCursor: String? = null
    

    /** 9.376: the manager CLI the profile was rewritten to, for holder retries. */
    private var mgrCliPath: String? = null

    /** 9.529: the module name declared by the profile being used (ksu_module_name). */
    private var koName: String? = null

    companion object {
        const val WORK_DIR = "/data/local/tmp/extract-kit"
        /** 9.328: reference chain binary plus the profile it loads（9.527 起只跑 --mode=tracefs）。 */
        private const val WACOM_BIN = "ek99491tracefs.bin"
        private const val WACOM_PATH = "/data/local/tmp/ek99491tracefs.bin"
        // Must stay byte-identical to PayloadCatalog.WACOM's asset (locked by regression test).
        private const val WACOM_SIZE = 131704
        private const val CHAIN_DIR = "/data/local/tmp/ek99491tracefs"
        private const val RUN_LOG = CHAIN_DIR + "/run.log"
        private const val PROFILE_ASSET = "payload/ek99491tracefs/ek99491tracefs-profile-6.6.json"
        /** 9.369: back to the 9.358 payload, so the 105-key JSON profile is back too and
         *  the 24-key key=value document the 9.366 chain wanted is no longer read. */
        private const val SYMS_ASSET = "payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-g554929766a0d-abogki544555896-4k.txt"
        private const val SYMS_SIZE = 13244
        /** 管理器 lib 文件名进入 shell/sed 前只允许这些字符（不含空格、引号、$、反引号、分号等）。 */
        private val SAFE_LIB_NAME = Regex("[A-Za-z0-9._+-]+")
        private const val SYMS_SHA = "9ef5a8c5f341a9c0a8d54fe6f3de9e34796ebbfeefcaf8d1e337e4795ba407e4"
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
            "6.1.128-android14-11-g52c266270871"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.128-android14-11-g52c266270871.txt", 13202, "b9dc30c7b04555f742a352fa4089d8d942dd2e78c9d6a52b8178b83ccf2bf1a2"),
            "6.1.128-android14-11-gdb3dc12cc397"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.128-android14-11-gdb3dc12cc397.txt", 13202, "ac7b44d6a007d883cd3bd136f075f71a90d87e2ea888186041b6a8682d4fdb7a"),
            "6.1.157-android14-11-g01d7b7f7ad74"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g01d7b7f7ad74.txt", 13202, "7fc823f970c463085028d54328e5a2460c192efa3fd83d5f37b6da767c3e9c4b"),
            "6.1.157-android14-11-g08de1e2b38ba"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g08de1e2b38ba.txt", 13202, "f8bc7af5567781ac797953205430eb386ad5120a8c6330906a8b31643b5aef61"),
            "6.1.157-android14-11-g12ec16899c1d"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g12ec16899c1d.txt", 13202, "db992c1253b52f843863f0320746ed8dc31ea1fae1cbc4ab96ef6b499d1086ee"),
            "6.1.157-android14-11-g17aaa32c57d4"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g17aaa32c57d4.txt", 13202, "a59be733a52c110b2ad3d7e12ee36e15bc9fd85e5a7ecb1dbf9ad1871e792892"),
            "6.1.157-android14-11-g2646292297b1"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g2646292297b1.txt", 13202, "a5f29eee0e247b35aa3d98bd5a3518f2de4917f51401c9ab99155b96bf468fd5"),
            "6.1.157-android14-11-g3306a328b7be"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g3306a328b7be.txt", 13202, "6724d08e8007557912e99fa05cab162488e16bc2c619541d2fe2ed4db54b39e9"),
            "6.1.157-android14-11-g8ad5c88ab453"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g8ad5c88ab453.txt", 13202, "021f260491423d7f2e00d21dea9860fe0d7dfacac3696af211f0dc952e0d19ef"),
            "6.1.157-android14-11-gaaa383620ebf"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-gaaa383620ebf.txt", 13202, "97990c6d223d13fc00f6a6ea770bd5ef63d22dc762f637dc49a3e6fa20670ce6"),
            "6.1.157-android14-11-gce4c681b9fb2"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-gce4c681b9fb2.txt", 13202, "99ec8dca96ecf56b90262cf78c0408c94a4b3d1ade3f18bf998bd673c1e9bb7a"),
            "6.1.157-android14-11-gce4e205aeafb"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-gce4e205aeafb.txt", 13202, "00b272419d9f3c86019888e7b4e498d55c65ddc301c124267a34759a9ee1c4fe"),
            "6.1.157-android14-11-geea2a15bc40e"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-geea2a15bc40e.txt", 13202, "f8c9ccbd022c3f17456def4bae0f8242377e5ac3b025e36eb3131810218922eb"),
            "6.1.157-android14-11-maybe-dirty"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-maybe-dirty.txt", 13200, "147153b8284333aef4192766837689e574b2dde3950899048a36febb62e47139"),
            "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.58-android16-6-g142ddad31e60-abogki576095858-4k.txt", 13336, "144388bfeb1a53cf687fd8c1ea06eb6e3d6aba22f00751fc51454548577adbc7"),
            "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k.txt", 13336, "765ae9f5b25df6c80689b207e6945b531ecc96c760cbbba4d23f97aeaec338aa"),
            "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.txt", 13336, "66b5e6862dbb481742d8204919156b1f8060708f9666ec7a736f5c40324e5f68"),
            "6.12.69-android16-6-g5fd39602326e-ab16372235-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.69-android16-6-g5fd39602326e-ab16372235-4k.txt", 13331, "191f9f208a5652ffba8d4aed03a4c75b1ef3bd4b9b5f06540cdf3efdcce0357e"),
            "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.12.81-android16-6-g890797cbdad4-abogki586174351-4k.txt", 13372, "807f936a50ba50d155ac98e5c7fd02f01ed146d4c08978f470d21fb0d8b1e858"),
            "6.6.118-android15-8-g0908354dac1b-ab16143355-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-g0908354dac1b-ab16143355-4k.txt", 13307, "d7d9d12edcda6d9e263bd5ff75f985d3ebdf83f74def76eb8f0d37eaef77f128"),
            // g554929766a0d：SYMS_ASSET 就是这张表。
            "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
                to Triple(SYMS_ASSET, SYMS_SIZE, SYMS_SHA),
            "6.6.118-android15-8-g893e848657cc-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-g893e848657cc-4k.txt", 13296, "3d6c70ac811769485dbcbf1d11d87fbdc968dca131a4e90f25b5b8cc7ab487a1"),
            "6.6.118-android15-8-ga812a1946391-abogki576098434-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-ga812a1946391-abogki576098434-4k.txt", 13244, "9a6141f02dd31f3ba0321aa78eabe381e19f05545c3027f216d20aea9b7e1c34"),
            "6.6.118-android15-8-gf17133276a57-abogki518694926-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-gf17133276a57-abogki518694926-4k.txt", 13244, "8cf1824d56f998e03170757b6239f70e06d4536c211a5132d312c275fdc4ae13"),
            "6.6.139-android15-8-g160d27909d27-abogki586174352-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.139-android15-8-g160d27909d27-abogki586174352-4k.txt", 13244, "a545f12489b817a492c878ff127eb259888eacea28127e65cc696d8600da5908"),
            "6.6.30-android15-8-g1717db422626-abogki388572729-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.30-android15-8-g1717db422626-abogki388572729-4k.txt", 13243, "7b7a1c7fcc56992100988917390594d1e35d6a5c191690b65a97b65e43b0a5ea"),
            "6.6.30-android15-8-ge59d9bc7b81b-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.30-android15-8-ge59d9bc7b81b-4k.txt", 13227, "126a6a85b710b6be2c09481fe6c4ad223512457037597e37d4f3195a35e41800"),
            "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k"
                to Triple("payload/ek99491tracefs/ek99491tracefs_syms-6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k.txt", 13243, "050ca097cc55aa1659b739537f829210350a26d1890bcec29e3716c9196071cb"),
        )
        private const val FALLBACK_PROFILE_PATH = "/data/local/tmp/ek99491tracefs-profile.json"
        private const val FALLBACK_CHAIN_DIR = "/data/local/tmp/ek99491tracefs-work"
        private const val PROFILE_SIZE = 3162
        private const val STAGE_DONE = "/data/local/tmp/ek99491tracefs.stage.done"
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

        private const val EOF = "\u0000__EOF__"
    }

    // ---------------------------------------------------------------- 连接层

    suspend fun ensureShell(): Boolean = withContext(Dispatchers.IO) {
        if (Shell.connected()) return@withContext true
        onStage("connect Shizuku UserService")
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
        /** ① 推送文件 / ② 执行提权 两段由调用方上屏。 */
        onPhase: ((RunPhase) -> Unit)? = null,
        loaderMode: String = "lateload",
    ): Outcome = withContext(Dispatchers.IO) {
        // 点击后不再先跑一次 `su -c id` 探「开跑前是否已有 root」：那是点击后的第一个阻塞点
        // （su 未授权时会一直等），而它的唯一用途是「要不要记开机成功」，这件事已经由
        // RunModel 侧读 /proc/modules 裁决。开机成功记录现在只看模块是否真的加载。
        if (mode.steps.isEmpty()) {
            // 单步模式也要走 App 下发的 late-load 脚本（9.199）
            val singleStage = if (ManagerAudit.deploy(ctx)) ManagerAudit.SCRIPT else null
            return@withContext runSingle(
                mode, allowUnmatched, onStageUpdate, managerPkg, safeMode,
                singleStage, onPhase, loaderMode,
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
        if (bootIdRaw.isNotEmpty()) clearStaleEvidence("chain")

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

        val total = mode.steps.size
        var last: Outcome? = null
        for ((index, id) in mode.steps.withIndex()) {
            val step = Modes.byId(id)
            onStageUpdate("[${index + 1}/$total] ${step.id}")
            log("======== step ${index + 1}/$total ${step.id} ========")
            // 都依赖它非空，漏传就退回纯 uid0（真机表现：uid=0 成功但管理器没加载）。
            val out = runSingle(
                step, allowUnmatched, onStageUpdate, managerPkg, safeMode, stageScript, onPhase, loaderMode,
            )
            last = out
            if (!out.ok) {
                log("! step ${index + 1} failed (${out.stage}); chain aborted")
                if (out.stage == "WACOM_PARKED_BOOT") {
                    log("! 本次开机已尝试过一次且失败（PARKED 标记 + exp.bootid 都在）；本次开机只允许触发一次，请重启手机后再试")
                }
                return@withContext out.copy(
                    // RunModel ("PARKED" there), which only sees this string.
                    stage = if (out.stage == "WACOM_PARKED_BOOT") "CHAIN_STOP:${step.id}:PARKED" else "CHAIN_STOP:${step.id}",
                    detail = out.detail + "\nchain stopped at step ${index + 1}/$total (${step.id})",
                )
            }
        }
        val done = last ?: Outcome(false, "CHAIN", "empty chain")
        // 成功只由 RunModel.settleOnModule 一处裁决并落盘（m01283 第 4/5 条：单一判据）。
        // 这里原来自己再 observeKsudModule(6s)、再写一次 last_ok_boot —— 与模型层 2s 窗并行，
        // 两侧看到的时间点不同就会出现「prefs 记了本次开机成功、横幅却报未成功」的两份事实。
        // 现在只留一行诊断，落盘权交给唯一裁决点。
        if (done.ok) log("[guard] 链路拿到结果；管理器注册与开机成功记录由界面层统一判定")
        done
    }

    private suspend fun runSingle(
        mode: Mode,
        allowUnmatched: Boolean,
        onStageUpdate: (String) -> Unit = onStage,
        managerPkg: String? = null,
        safeMode: Boolean = false,
        stageScript: String? = null,
        onPhase: ((RunPhase) -> Unit)? = null,
        loaderMode: String = "lateload",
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
        clearStaleEvidence("single")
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
        // device.cfg 闸门（NO_CFG）、ek98260 的 warm-up "check"、payload deploy 与结尾的
        // verify/isRooted 判据全部删除。引擎里现在只剩 99491 tracefs 一条链。
        // m01283 第 7 条：tracefs 是**执行期**资源，不在起跑前挡人。探到的只是通用可写性，
        // 而 payload 真正要的是 rss_stat/trigger 可写与 trace_pipe_raw 可读 —— 探针≠判据，
        // 所以这里只留一行线索，真挂了由链自己吐出具体原因（ExtractEngine.kt:226 的 probe 仍保留）。
        if (!env.tracefs) log("· tracefs 不可写：leak 可能拿不到 k_itimer / slide，继续执行，由链报原因")

        // 安全模式用 work 目录里的标记文件传给 ksu_stage.sh（env 会被 execve 清掉，文件最稳）
        val safeFlag = "$WORK_DIR/safe_mode"
        Shell.exec(if (safeMode) "mkdir -p $WORK_DIR && touch $safeFlag" else "rm -f $safeFlag")
        if (safeMode) log("· safe mode: on (modules disabled before late-load, restored on success)")

        // 99491 tracefs 链（wacom HID UAF → cred patch），与 EK-53361 并列：
        // 常量按 build 编死，只跑 payload/ek99491tracefs/<已标定 build>，名单外直接拒跑。
        // 与管理器注册都在那个进程里完成（in-process finit_module），--exec 只跑 ksu_stage.sh 复核。
        val fam = ReleaseMatrix.familyOf(env.kernel) ?: ""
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
        return@withContext runEk99491tracefsChain(wp, env, mgrSafe, onStageUpdate, onPhase, persists = mode.persists, loaderMode = loaderMode)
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

    // ---------------------------------------------------------------- late-load / deploy helpers


    /**
     * 9.7xx（G14-02）：每轮开跑前清掉上一轮留下的证据文件。
     *
     * root_uid / mgr_registered 由 payload 与 ksu_stage.sh 在 0777 工作目录里以 0666 写出，
     * 全树只有「成功且开安全模式」才会删（RunModel.cleanupTmpAfterRoot）。留下上一轮的
     * root_uid=0，会被本轮 verify 读成「本轮已有 root」，也会让 mgr_registered 显示上一轮
     * 的管理器注册结果。清掉的成本是一条 exec；不清的代价是跨轮假阳性。
     */
    private fun clearStaleEvidence(where: String) {
        val r = Shell.exec("rm -f " + ROOT_UID_FILE + " " + WORK_DIR + "/mgr_registered 2>/dev/null; echo CLEANED")
        if (r.second.contains("CLEANED")) log("\u00b7 stale evidence cleared (" + where + ")")
        else log("! stale evidence NOT cleared (" + where + "): " + ShellFailure.summary(r.second, 120))
    }

    private fun isRooted(verify: List<String>): Boolean =
        verify.firstOrNull { it.startsWith("su \u2192") }?.contains("uid=0") == true

    /**
     * 5 行判定文本（id / su / manager / 模块 / getenforce）。格式被 Verdict 与测试直接依赖，
     * 不要改前缀。
     *
     * 9.7xx: 原先每行各发一次 exec（最多 7 次往返），现在把四条 shell 侧读数合并成
     * **一条** exec、用 \u0001 分隔；模块名判活与 root 通道判活各自保留（前者要 grep
     * /proc/modules，后者必须走 execRoot）。7 → 3 次往返。
     */
    private fun verify(): List<String> {
        val mods = one("grep '^" + koAlias() + " ' /proc/modules 2>&1")
        val rootSu = Shell.execRoot("id 2>&1")
        val sep = "\u0001"
        val bundle = one(
            "printf '%s$sep' " + "\"" + "$(cat " + ROOT_UID_FILE + " 2>/dev/null)" + "\"; " +
                "printf '%s$sep' " + "\"" + "$(cat " + WORK_DIR + "/mgr_registered 2>/dev/null)" + "\"; " +
                "printf '%s$sep' " + "\"" + "$(id 2>&1)" + "\"; " +
                "printf '%s$sep' " + "\"" + "$(getenforce 2>&1)" + "\"",
        )
        val parts = bundle.split(sep)
        val oneShotRaw = parts.getOrNull(0).orEmpty().trim()
        val mgrRaw = parts.getOrNull(1).orEmpty().trim()
        val idRaw = parts.getOrNull(2).orEmpty().trim()
        val enfRaw = parts.getOrNull(3).orEmpty().trim()
        // 9.7xx（本轮审查 G2-02 / G14-02）：root_uid 是 payload 在 0777 工作目录里写的 0666 文件，
        // 任何同域进程都能预先写一个 "0" 进去，所以它只能进日志，**不再参与 rooted 判定**。
        // 以前那种 "rootSu!=255 && root_uid==0 -> uid=0 (payload root-cmd, one-shot)" 等于
        // 把「谁都能写的文件」当作 root 证据，可以在完全没提权时把本轮报成 rooted。
        // 现在判 root 只有一条路：真的执行一次 id 并看到 uid=0。
        val su = when {
            rootSu.first == 0 && rootSu.second.contains("uid=0") -> rootSu.second.trim()
            rootSu.first == 255 -> ""
            else -> Shell.exec("su -c id 2>&1").second.trim()
        }
        val claim = if (oneShotRaw.isNotEmpty()) {
            " [payload claim root_uid=" + oneShotRaw.take(16) + ", not evidence]"
        } else ""
        val mgr = mgrRaw.ifEmpty { "(unregistered)" }
        val ks = mods.split(" ").filter { it.isNotBlank() }.take(3).joinToString(" ").ifEmpty { "(none)" }
        val suId = shortId(su).replace("\n", " ")
        return listOf(
            "id \u2192 " + shortId(idRaw).replace("\n", " "),
            "su \u2192 " + suId + claim,
            "manager \u2192 " + mgr,
            koAlias() + " -> " + ks,
            "getenforce \u2192 " + enfRaw,
        )
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val d = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(d.size * 2)
        for (b in d) sb.append("%02x".format(b))
        return sb.toString()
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
            // 9.7xx: 原先是 wc -c 与 sha256sum 两次往返，改用合并成一条的 verifyBytes。
            if (verifyBytes(dest, bytes.size, want)) return dest
            log("! push verify failed on " + dest)
        } else {
            log("! push failed (" + dest + "): " + pushed.second.trim())
        }
        val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        for (p in listOf(dest, FALLBACK_PROFILE_PATH)) {
            val dir = p.substringBeforeLast('/')
            Shell.exec("mkdir -p " + dir + " 2>/dev/null; chmod 0777 " + dir + " 2>/dev/null; rm -f " + p + " 2>/dev/null")
            Shell.exec("echo " + b64 + " | base64 -d > " + p + " 2>/dev/null; echo rc=\$?")
            if (verifyBytes(p, bytes.size, want)) return p
        }
        return null
    }

    /** 9.404: the same verify-then-base64 fallback as pushProfileBytes, for non-profile payloads. */
    private fun pushBytesVerified(dest: String, bytes: ByteArray): String? {
        val want = sha256Hex(bytes)
        Shell.exec("rm -f " + dest)
        val pushed = Shell.pushFile(dest, bytes, executable = false)
        if (pushed.first == 0) {
            // 9.7xx: wc -c + sha256sum 两次往返合并成 verifyBytes 一次。
            if (verifyBytes(dest, bytes.size, want)) return dest
            log("! push verify failed on " + dest)
        } else {
            log("! push failed (" + dest + "): " + pushed.second.trim())
        }
        val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        Shell.exec("mkdir -p " + dest.substringBeforeLast('/') + " 2>/dev/null; rm -f " + dest + " 2>/dev/null")
        Shell.exec("echo " + b64 + " | base64 -d > " + dest + " 2>/dev/null; echo rc=\$?")
        return if (verifyBytes(dest, bytes.size, want)) dest else null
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
        // 9.7xx: pushFile(executable = true) 已在服务端 chmod 493，探针 repairCommand 也 chmod 0755
        // 并 test -x，原来那条 chmod 是第三次重复；wc -c 与 sha256sum 也合成一条（verifyBytes）。
        if (dest != finalPath) Shell.exec("mv -f " + dest + " " + finalPath + " 2>&1")
        if (!verifyBytes(finalPath, WACOM_SIZE, want)) {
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
                // 9.7xx: -V 打出 ksud banner 就说明已经找到，其余候选每个还要 2 次往返
                // （-V 还会把这个 .so 当程序跑一次），没有继续打分的必要。
                if (score >= 1000) break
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
        val finalIssues = WacomCalib.validate(String(bytes, Charsets.UTF_8))
        if (finalIssues.isNotEmpty()) {
            log("! PROFILE_DEPLOY: refusing invalid profile: " + finalIssues.first())
            return null
        }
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
        // one stamp of a kernel also covers that image rebuilt under another -abogkiNNN stamp.
        val alt = symsTableFor(kernel) ?: run {
            log("! syms: no packaged symbol table for this release; calibrate it to generate ko-syms")
            return null
        }
        val pushed = pushAssetWithFallback(alt.first, alt.second, alt.third, named)
        if (pushed == null) return null
        // keep a release-agnostic copy for older payloads and manual runs
        // 9.7xx: 同一份字节不再全量推一遍（rm + push + 两次校验 = 3 次往返），直接 cp 已校验的文件。
        Shell.exec("cp -f " + named + " " + dir + "/ko-syms.txt 2>/dev/null")
        log("\u00b7 syms: " + alt.first + " (" + alt.second + " B) -> " + named)
        return pushed
    }

    /** 9.406: the table that covers this release, or null when we ship none. */
    private fun symsTableFor(kernel: String): Triple<String, Int, String>? =
        SYMS_BY_RELEASE.entries.firstOrNull { RelMatch.same(it.key, kernel) }?.value
    // ---------------------------------------------------------------- 9.328 reference chain

    private suspend fun runEk99491tracefsChain(
        wp: Payload,
        env: Env,
        managerPkg: String?,
        onStageUpdate: (String) -> Unit,
        onPhase: ((RunPhase) -> Unit)? = null,
        persists: Boolean = false,
        loaderMode: String = "lateload",
    ): Outcome = withContext(Dispatchers.IO) {
        val binName = WACOM_BIN
        val binPath = WACOM_PATH
        val baseDir = CHAIN_DIR
        val fbDir = FALLBACK_CHAIN_DIR
        onPhase?.invoke(RunPhase.PREPARE)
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
        // 9.7xx: 原来是「ls -ld 看一次 → rm -rf → mkdir → 再看一次 → 兜底再两次」最多 5 次往返，
        // 而真正要的只是「这个目录可写」。改成一条幂等命令（存在就不动它，免得删掉上一轮
        // 尚在驻留的 payload 工作区），失败才走兜底。
        val dirProbe = one(
            "mkdir -p " + chainDir + " 2>/dev/null; chmod 0777 " + chainDir + " 2>/dev/null; ls -ld " + chainDir + " 2>/dev/null",
        )
        if (!dirProbe.startsWith("d")) {
            log("! chain workdir is not a directory (" + dirProbe + "); switching to " + fbDir)
            val fbOk = one(
                "mkdir -p " + fbDir + " 2>/dev/null; chmod 0777 " + fbDir + " 2>/dev/null; ls -ld " + fbDir + " 2>/dev/null",
            )
            if (!fbOk.startsWith("d")) {
                log("! fallback chain workdir is not a directory (" + fbOk + ")")
                return@withContext Outcome(false, "WACOM_WORKDIR", "chain workdir and fallback are both unavailable", env)
            }
            chainDir = fbDir
        }
        val runLog = chainDir + "/run.log"
        log("\u00b7 chain workdir: " + chainDir)
        val mgr = managerPkg ?: "com.sukisu.nova"
        val prof = deployProfile(chainDir, env.kernel, mgr)
        if (prof == null) {
            return@withContext Outcome(false, "WACOM_PROFILE", "wacom.profile could not be deployed", env)
        }
        // 一起删掉；旧装机残留的 prefs 值（"real_cred"/"no-tracefs"/空）一律归到 tracefs，
        // 不再让界面选到一条不存在的分支。
        val branch = "tracefs"
        log("\u00b7 chain: mode=" + branch + " ksu=inline manager=" + mgr +
            " bin=" + binName + " workdir=" + chainDir)
        // the workdir) so the .so's own late-load installs ksud into /data/adb by itself;
        // the profile key ksu_ksud_name is repointed at the .so name, and a "ksud" link is
        // left behind for the legacy name.
        val cliPath = mgrCliPath
        if (cliPath.isNullOrBlank()) {
            log("! chain: manager so path unknown; late-load will not find the manager ksud in " + chainDir)
        } else {
            val so = cliPath.substringAfterLast('/')
            if (!SAFE_LIB_NAME.matches(so) || so.toByteArray(Charsets.UTF_8).size > 127) {
                log("! chain: manager so name is unsafe or exceeds the C profile value buffer; skipped: " + so)
            } else {
                val dest = chainDir + "/" + so
                val qCli = Ek53361.shSingleQuote(cliPath)
                val qDest = Ek53361.shSingleQuote(dest)
                val qLink = Ek53361.shSingleQuote(chainDir + "/ksud")
                val staged = one("rm -f " + Ek53361.shSingleQuote(dest + ".new") + " 2>/dev/null; cp " + qCli + " " + Ek53361.shSingleQuote(dest + ".new") +
                    " 2>&1 && chmod 0755 " + Ek53361.shSingleQuote(dest + ".new") + " 2>&1 && mv -f " + Ek53361.shSingleQuote(dest + ".new") + " " + qDest +
                    " 2>&1 && ln -sf " + Ek53361.shSingleQuote(so) + " " + qLink + " 2>&1 && ls -l " + qDest + " " +
                    qLink + " 2>&1; test -x " + qDest + " && echo STAGED_OK || echo STAGED_FAIL")
                if (!staged.contains("STAGED_OK")) {
                    log("! chain: staging the manager so failed; abort before running the payload: " + staged)
                    return@withContext Outcome(
                        false,
                        "WACOM_STAGE",
                        "manager ksud so could not be staged in " + chainDir + " (see log)",
                        env,
                    )
                }
                log("\u00b7 chain: so <- " + cliPath)
                staged.lineSequence().filter { it.isNotBlank() && !it.contains("STAGED_") }
                    .forEach { log("\u00b7 chain: so => " + it.trim()) }
                val sedExpr = "s/(\"ksu_ksud_name\"[[:space:]]*:[[:space:]]*\")[^\"]*/\\1" + so + "/"
                val rep = one("sed -i -E " + Ek53361.shSingleQuote(sedExpr) + " " + Ek53361.shSingleQuote(prof) + " 2>&1; " +
                    "grep -o " + Ek53361.shSingleQuote("\"ksu_ksud_name\": \"[^\"]*\"") + " " + Ek53361.shSingleQuote(prof) + " 2>/dev/null")
                log("\u00b7 chain: profile -> " + rep.ifBlank { "no response" })
            }
        }
        // 统一收尾：payload 只做到 uid=0 + permissive 窗口；装载器分支、管理器注册、enforce 回写交给 ek_finalize.sh。
        val finDir = "/data/local/tmp/extractkit-fin"
        val modeNorm = if (loaderMode == "kopatch") "kopatch" else "lateload"
        val loaderBytes = assetBytes("payload/ek-loader/ek-loader")
        val extractorBytes = assetBytes("payload/ek-extractko/ek-extractko")
        if (loaderBytes == null || extractorBytes == null) {
            return@withContext Outcome(false, "WACOM_DEPS", "apk 里缺少 99491 收尾依赖（ek-loader / ek-extractko）", env)
        }
        // kopatch 绑符号与统一 finalizer 的装载器清零共用全符号表。
        val ksToken = Ek53361Table.tokenOf(env.kernel)
        val ksyms = EkKsyms.resolve(ctx, env.kernel, ksToken)
        if (ksyms == null) {
            return@withContext Outcome(
                false,
                "WACOM_SYMS",
                "装载器清零/绑定需要全符号表，apk/标定里没有 " + (EkKsyms.assetPath(ksToken) ?: EkKsyms.ASSET_DIR),
                env,
            )
        }
        val ksymsPath = finDir + "/ksyms/" + EkKsyms.fileName(ksToken ?: "local")
        one("mkdir -p " + finDir + " " + finDir + "/ksyms 2>/dev/null; chmod 0777 " + finDir + " " + finDir + "/ksyms 2>/dev/null")
        val deps = mutableListOf(
            Triple(finDir + "/ek-loader", loaderBytes, true),
            Triple(finDir + "/ek-extractko", extractorBytes, true),
            Triple(ksymsPath, ksyms, false),
        )
        log("\u00b7 99491 fin: ksyms " + ksyms.size + " B -> " + ksymsPath + "（绑定与装载器清零共用）")
        val ens = Shell.ensureFiles(deps)
        if (ens.rc != 0) return@withContext Outcome(false, "WACOM_DEPS", "收尾依赖推送失败: " + ens.why, env)
        val finEnv = "EXTRACTKIT_LOADER=" + modeNorm +
            " EK_LOADER_MODE=" + modeNorm +
            " EXTRACTKIT_FIN_DIR=" + finDir +
            " EXTRACTKIT_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh" +
            " EK_FINALIZE_SH=/data/local/tmp/extract-kit/ek_finalize.sh" +
            " EXTRACTKIT_STAGE=/data/local/tmp/extract-kit/ksu_stage.sh" +
            " EXTRACTKIT_MGR=" + Ek53361.shSingleQuote(mgr) +
            " EXTRACTKIT_SYMS=" + Ek53361.shSingleQuote(ksymsPath) +
            " EXTRACTKIT_SLIDE_LOG=" + Ek53361.shSingleQuote(runLog) +
            (if (cliPath.isNullOrBlank()) "" else " EXTRACTKIT_KSUD_PATH=" + Ek53361.shSingleQuote(cliPath))
        // pipefail 必须留在命令里：否则 `payload | tee run.log` 的退出码始终是 tee 的 0，
        // 载荷任何非零退出都会被日志误报成 reason=exit=0。
        // 上游 tracefs non-mainline 引擎：exp/ko_patch/ksu_boot 三对象，JSON profile 提供标定偏移；
        // cred/caps 由 pchain/uchain/uinput carrier 写入，成功后才交外部 finalizer。
        val chainCmd = "set -o pipefail; cd /data/local/tmp && env " + finEnv + " ./" + binName +
            " --mode tracefs --ksu --syms " + Ek53361.shSingleQuote(ksymsPath) + " --profile " + Ek53361.shSingleQuote(prof) + " 2>&1 | tee " + Ek53361.shSingleQuote(runLog)
        log("---- ek99491tracefs payload: " + chainCmd)
        onPhase?.invoke(RunPhase.EXEC)
        onStageUpdate("ek99491tracefs payload (upstream tracefs engine + external finalizer)")
        val res = stream(
            cmd = chainCmd,
            markers = listOf("[+] ksu ready"),
            timeoutSec = 600,
            // 载荷打完 "[+] ksu ready" 后驻留持页、永不 EOF，false 下 keepAlive 永远为假 => 空等到
            // timeoutSec=600 判 timedOut => late=false => 报 WACOM_FAILED，随后 streamEndAction
            // (eof=false, keepAlive=false)=TERMINATE 把持页进程打死。改成读该 Mode 的 persists 字段
            // 命中 marker 后只收 800 ms 尾部就脱离，LEAVE 而不是 TERMINATE。
            persistOnSuccess = persists,
            // Only failure lines present in the rebuilt Aoki payload; an early abort must never be reported as exit=0.
            failMarkers = listOf("[-] cred leak failed", "PARKED (reboot required)", "SIGCLEAR=failed", "[-] ksu: sig_enforce clear failed", "[-] ksu: permissive window failed", "[-] ksu: finalizer missing", "[-] ksu: finalize failed", "[-] ksu: finalizer did not complete"),
            onStageUpdate = onStageUpdate,
        )
        // root-shell grep was itself a binder call: when the service went away just
        // after the payload armed root, its DeadObjectException was logged as a
        // non-numeric ready count and turned a loaded KSU back into failure.
        // 成功线只由 stream 的最终结果决定：marker 后若超时、被 parked 或出现失败证据都不算 ready。
        // 成功只看 marker：驻留（parked/timedOut）是载荷的设计，marker 之后的失败串也只是尾部噪声。
        val finLine = "EK_FINALIZE=OK mode=" + modeNorm + " mgr=" + mgr + " enforce=1 registered=verified"
        val finSeen = one("grep -cxF " + Ek53361.shSingleQuote(finLine) + " " + Ek53361.shSingleQuote(runLog) + " 2>/dev/null").trim().toIntOrNull() == 1
        val late = res.ok && res.marker == "[+] ksu ready" && finSeen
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
        val session = Shell.stream(cmd, tracked = true)
            ?: return StreamOutcome(false, null, false, Shell.error() ?: "UserService not connected")
        val queue = LinkedBlockingQueue<String>()
        // reader 异常不能伪装成正常 EOF：放在哨兵前缀后的独立字段，主循环据此判失败。
        val readError = java.util.concurrent.atomic.AtomicReference<String?>(null)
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
        var loggedLines = 0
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
            // m01774：每一条输出都进日志。以前只留含 fail/error/park/ready/ksu/uid=0/oracle 的行，
            // 链里绝大多数输出（标定值、spray 计数、每步的 rc）被丢，出问题只能看到结论看不到过程。
            if (loggedLines < maxStreamLogLines) {
                log(if (line.length <= 2_000) line else line.take(2_000) + " …(+" + (line.length - 2_000) + " 字符)")
                loggedLines++
                if (loggedLines == maxStreamLogLines) {
                    log("· 本次输出已达 " + maxStreamLogLines + " 行，后续只判标记、不再写日志")
                }
            }
            val hit = StageMap.classify(line)
            if (hit != null) {
                val (nextLabel, label) = StageMap.nextLabel(stageCursor, hit.stage)
                stageCursor = nextLabel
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
        exit = runCatching { session.exitCodeOrNull() }.getOrNull()
        } finally {
            // 驻留成功（包括随后被取消）时 reader 转后台排空并丢弃输出，永不 close 读端或杀远端。
            if (keepAlive) detached.set(true) else runCatching { reader.interrupt() }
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
