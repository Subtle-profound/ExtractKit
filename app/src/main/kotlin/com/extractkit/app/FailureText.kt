package com.extractkit.app

/**
 * 用户要求（m01283 第 3/4/5 条）：
 *
 *  - 失败必须说清**是哪一步**失败，不能所有失败都写成同一句话；
 *  - 「/proc/modules 里没有 ksud」只用于最后一步：漏洞已经把 cred 改到 uid=0，但管理器没注册；
 *  - 读不到 /proc/modules 是「无法确认」，不是「未注册」。
 *
 * 入参是链路自己吐出来的 stage 码（Outcome.stage）与 detail；detail 已经整段写进日志，
 * 这里只取一句能放状态栏的中文原因。
 */
internal fun chainFailureText(stage: String, detail: String): String {
    val first = detail.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
    val why = when {
        stage == "SHELL_UNAVAILABLE" -> "Shizuku 的 shell 通道断了（UserService 没连上）"
        stage == "SAME_BOOT" -> "本次开机已经跑过一轮（这类 UAF 是一次性的），重启后再试"
        stage == "NO_CFG" -> "没有这颗内核的偏移数据：内置表没命中，也没标定过"
        stage == "NO_TRACEFS" -> "tracefs 不可用，链挂了事件却读不到结果"
        stage == "DEPLOY" -> "推送 payload 失败（没推上去就不跑，避免用旧字节）"
        stage == "PAYLOAD_EXEC" -> "payload 推上去了但执行被拒（属主 / noexec / SELinux）"
        stage == "PARKED" -> "payload 停在等待状态，没有给出结果"
        stage == "EXPLOIT" -> "漏洞利用没命中成功标记" + (first?.let { "：" + it } ?: "")
        stage == "CHAIN" -> "链路中途停住"
        stage.startsWith("CHAIN_STOP:") ->
            "链路在 " + stage.removePrefix("CHAIN_STOP:").substringBefore(':') + " 这一步停住" +
                (first?.let { "：" + it } ?: "")

        stage == "EK53361_NO_ENGINE" || stage == "EK99235_NO_ENGINE" -> "安装包里缺少引擎字节"
        stage == "EK53361_NO_PROFILE" || stage == "EK99235_NO_PROFILE" -> "缺这颗内核的链 profile"
        stage == "EK53361_NO_SCRIPT" || stage == "EK99235_NO_SCRIPT" -> "安装包里缺少链脚本"
        stage == "EK53361_NO_POST" -> "安装包里缺少收尾脚本"
        stage == "EK53361_NO_MANAGER" || stage == "EK99235_NO_MANAGER" -> "没选根管理器，装不了 ksud"
        stage == "EK53361_NO_DIR" || stage == "EK99235_NO_DIR" -> "建不了 0777 工作目录"
        stage == "EK53361_PUSH_FAILED" || stage == "EK99235_PUSH_FAILED" -> "推送链文件失败"
        stage == "EK53361_NO_SHELL" || stage == "EK99235_NO_SHELL" -> "Shizuku 的 shell 通道断了"
        stage == "EK53361_READ_ERROR" || stage == "EK99235_READ_ERROR" -> "读链的输出时断了"
        stage == "EK99235_NO_HARNESS" -> "安装包里缺 99235 的 harness 脚本"
        stage == "EK99235_NO_KERNEL_RELEASE" -> "读不到内核版本（uname -r 无输出）"
        stage == "EK99235_MODULE_NOT_LIVE" -> "模块没起来（harness 跑完但 /proc/modules 无 kernelsu）"
        stage == "EK99235_KSU_INSTALL_FAILED" -> "模块装上了，但 ksu_stage.sh 没把管理器装好"
        stage == "EK99235_NO_KASLR" -> "EK-99235 拿不到 KASLR slide（没有 kaslrleak 结果，也没有本机标定）"
        stage == "EK99235_NO_STAGE" -> "ksu_stage.sh 下发失败"
        stage == "EK99235_NO_VERDICT" -> "链没有给出判定"

        // m01283③：链自己的 R* 码必须翻成人话，不能落到下面那两条通用串上。
        stage.startsWith("EK53361_R") -> {
            val code = stage.removePrefix("EK53361_")
            val base = EK53361_CODE[code] ?: "链失败（" + code + "）"
            val whyTok = EK53361_WHY_RE.find(first ?: "")?.groupValues?.get(1)
            val w = whyTok?.let { EK53361_WHY[it] }
            if (w != null) base + "：" + w else base
        }
        // 兜底两臂：链自己加的细分码也必须能翻成人话，别掉到 detail 首行的英文里。
        stage.startsWith("EK53361_") -> "EK-53361 链失败（" + stage.removePrefix("EK53361_") + "）"
        stage.startsWith("EK99235_") -> "EK-99235 链失败（" + stage.removePrefix("EK99235_") + "）"

        stage == "WACOM_UNSUPPORTED" -> "这颗内核不支持 wacom 链"
        stage == "WACOM_UNMATCHED" -> "wacom 链没有这颗内核的匹配（内置/标定都没有）"
        stage.startsWith("WACOM_") -> "wacom 链准备失败（" + stage.removePrefix("WACOM_") + "）"

        else -> null
    }
    return why ?: first ?: ("链路失败（" + stage + "）")
}

/**
 * 状态栏只放最短的词（用户 m02414）：一行能看清「哪一步失败了」就够了，
 * 长句一律走 chainFailureText() / *Detail() 进日志文件。
 */
internal fun failHeadline(stage: String): String = when {
    stage == "SHELL_UNAVAILABLE" -> "Shizuku 断开"
    stage == "SAME_BOOT" -> "本次开机已跑过"
    stage == "NO_CFG" -> "缺偏移数据"
    stage == "NO_TRACEFS" -> "tracefs 不可用"
    stage == "DEPLOY" -> "推送失败"
    stage == "PAYLOAD_EXEC" -> "payload 无法执行"
    stage == "PARKED" -> "payload 停住"
    stage == "EXPLOIT" -> "漏洞未命中"
    stage == "CHAIN" || stage.startsWith("CHAIN_STOP:") -> "链路中断"
    stage.startsWith("EK53361_") ->
        EK53361_SHORT[stage.removePrefix("EK53361_")] ?: ("EK-53361 " + stage.removePrefix("EK53361_"))
    stage.startsWith("EK99235_") ->
        EK99235_SHORT[stage.removePrefix("EK99235_")] ?: ("EK-99235 " + stage.removePrefix("EK99235_"))
    stage == "WACOM_UNSUPPORTED" -> "内核不支持"
    stage == "WACOM_UNMATCHED" -> "未适配·去标定"
    stage.startsWith("WACOM_") -> "内核不匹配"
    else -> "链路失败"
}

/** 最后一步的两串字：短词上状态栏，长句进日志。uid=0 到手但管理器没注册，和「读不到 /proc/modules」必须分开说。 */
internal fun managerNotRegisteredText(): String = "注册管理器失败"
internal fun managerNotRegisteredDetail(): String =
    "管理器未成功注册：已经拿到 uid=0，但 /proc/modules 里没有 ksud"

internal fun moduleUnknownText(): String = "无法确认注册"
internal fun moduleUnknownDetail(): String =
    "无法读取 /proc/modules，不能确认管理器是否注册（不等于未注册）"

/** EK-53361 的 R 码表（来自 assets/payload/ek53361/ek53361_chain.sh 的 EK53361_RESULT=R* 行）。 */
private val EK53361_CODE: Map<String, String> = mapOf(
    "R0" to "前置检查不过",
    "R1" to "SELinux 还停在 enforcing，没能切成 permissive",
    "R2" to "读不到 cred 信息（缺偏移 / 锚点）",
    "R3" to "能力写没命中目标进程",
    "R4" to "子进程没拿到 uid=0",
    "R5" to "没收到子进程回报",
    "R6" to "ksud 模块没加载（/proc/modules 里没有 kernelsu）",
    "R7" to "收尾脚本没跑起来",
    "R8" to "收尾脚本执行失败",
    "R9" to "链文件不全或没选根管理器",
    "R10" to "装模块失败（缺 .ko 或 KMI 未知）",
    "R11" to "锚点泄漏失败（找不到可用的内核对象）",
    "R12" to "起不了链：另一个实例占着脚本锁",
    "R13" to "链文件被判定不可信",
)

private val EK53361_WHY_RE = Regex("why=([a-z0-9_]+)")

/** 同一个 R 码下的细分 why 码（R9/R10/R12/R13 等多义码）。 */
private val EK53361_WHY: Map<String, String> = mapOf(
    "engine_missing" to "安装包里缺 EK-53361 引擎",
    "profile_missing" to "缺这颗内核的 profile",
    "profile_chain2_blocked" to "这个 profile 明确禁止 chain2",
    "no_manager" to "没选根管理器",
    "busy_another_run" to "另一次运行还没结束",
    "lock_unavailable" to "拿不到脚本锁（上一次残留）",
    "precheck_modules_disabled" to "内核模块加载被禁用",
    "precheck_lockdown" to "内核处于 lockdown",
    "payload_tampered" to "链文件字节被改（sha256 不符）",
    "postlog_not_from_this_run" to "收尾日志不是本轮的（旧日志残留）",
    "still_enforcing" to "SELinux 仍在 enforcing",
    "anchor_leak_failed" to "锚点泄漏没成功",
    "no_credinfo" to "读不到 cred 信息",
    "cap_write_miss" to "能力写没命中",
    "post_exec_failed" to "收尾脚本执行失败",
    "post_never_ran" to "收尾脚本没跑起来",
    "ko_missing" to "找不到要装的 .ko",
    "kmi_unknown" to "编译器 KMI 未知，选不出 .ko",
    "ksud_not_loaded" to "模块没加载（/proc/modules 里没有 kernelsu）",
    "child_not_uid0" to "子进程没拿到 uid=0",
    "no_child_report" to "收尾脚本没回报",
)

/** 状态栏短词：同一批 stage 码的缩写（R 码 + NO_* / FAILED）。 */
private val EK53361_SHORT: Map<String, String> = mapOf(
    "R0" to "前置检查不过", "R1" to "SELinux 未放开", "R2" to "读不到 cred",
    "R3" to "能力写未命中", "R4" to "未拿到 uid0", "R5" to "无子进程回报",
    "R6" to "模块未加载", "R7" to "收尾脚本未跑", "R8" to "收尾脚本失败",
    "R9" to "链文件不全", "R10" to "装模块失败", "R11" to "锚点泄漏失败",
    "R12" to "脚本锁被占", "R13" to "链文件不可信",
    "NO_ENGINE" to "缺引擎", "NO_PROFILE" to "缺 profile", "NO_SCRIPT" to "缺链脚本",
    "NO_POST" to "缺收尾脚本", "NO_MANAGER" to "未选管理器", "NO_DIR" to "建不了目录",
    "PUSH_FAILED" to "推送失败", "NO_SHELL" to "Shizuku 断开", "READ_ERROR" to "读链输出失败",
    "FAILED" to "链失败",
)

private val EK99235_SHORT: Map<String, String> = mapOf(
    "NO_ENGINE" to "缺引擎", "NO_PROFILE" to "缺 profile", "NO_SCRIPT" to "缺链脚本",
    "NO_MANAGER" to "未选管理器", "NO_DIR" to "建不了目录", "PUSH_FAILED" to "推送失败",
    "NO_SHELL" to "Shizuku 断开", "READ_ERROR" to "读链输出失败",
    "NO_HARNESS" to "缺 harness", "NO_KERNEL_RELEASE" to "读不到内核版本",
    "MODULE_NOT_LIVE" to "模块未加载", "KSU_INSTALL_FAILED" to "注册管理器失败",
    "NO_KASLR" to "拿不到 KASLR", "NO_STAGE" to "脚本下发失败", "NO_VERDICT" to "链无判定",
    "FAILED" to "链失败",
)