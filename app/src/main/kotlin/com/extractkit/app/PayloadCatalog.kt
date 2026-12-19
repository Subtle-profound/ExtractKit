package com.extractkit.app

/** 随 APK 打包的 payload（assets/payload 下），sha256 与上游 assets/SHA256SUMS 一致。 */
data class Payload(
    val name: String,
    val asset: String,
    val sha256: String,
    val note: String,
)

object Payloads {
    // 9.688（用户 m11708「直接把98260链路删除及其资源」）：ek98260（CVE-2026-98260
    // POSIX timer UAF）这条链整体下架 —— 随包字节 assets/payload/ek98260、payload/src
    // 里的两份源码、ConfigGen 的 device.cfg 闸门都不再服务于任何链。
    // 依据：本机 6.6.118-g554929766a0d 上 15/15 写原语 miss，载荷 park 后 App 只能空等 420s。
    // 现在引擎里能跑的只有 ek99491tracefs（tracefs/wacom 分支）。
    /**
     * 9.298：EK-W1（wacom HID UAF）链的载荷，每支内核一份。
     *
     * 9.328 起换成参考实现：`--mode=<branch> --ksu --profile <json>`（9.527 起 branch 恒为 tracefs），
     * 内核常量全部来自 profile，单进程内完成 finit_module + ksud install + late-load，
     * 不再 exec 一个没有 capability 的 stage 脚本。
     */
    fun wacom(f: String, sha256: String, note: String = ""): Payload = Payload(
        "ek99491tracefs-" + f,
        "payload/ek99491tracefs/ek99491tracefs-" + f,
        sha256,
        note.ifEmpty() {
            "static arm64, wacom HID UAF -> cred patch -> our ksu_stage runs as uid=0 (single pass)"
        },
    )

    val WACOM: Map<String, Payload> = mapOf(
        // 9.402：99491 载荷是数据驱动的（exp.c 只 strcmp(uname release)，uhid/cred/input 偏移
        // 全从 profile 读），上游原本就是针对 6.12.58 写的，6.6 才是适配出来的。所以 6.12 不需要
        // 另编一份二进制：同一份 131,776 B 走这个别名条目，常量由 WacomBuiltin 里
        // 6.12.58-…-gdf8d34cadbf7 那份 profile 提供。
        "6.12" to Payload(
            "ek99491tracefs-6.6",
            "payload/ek99491tracefs/ek99491tracefs-6.6",
            "862425225847c065e9d399c50751195c12acf69ef5ae3d25e3d808839ca03d39",
            "9.402: same 99491 binary as 6.6 (release + profile decide every offset), now also mapped for family 6.12",
        ),
        // 9.405: 6.1 同样走这一份二进制，profile + ko-syms 由标定按 build 生成。
        // 上游的 UAF 路径是 uhid/timer 通用的，逐 build 的只有结构偏移和符号地址。
        "6.1" to Payload(
            "ek99491tracefs-6.6",
            "payload/ek99491tracefs/ek99491tracefs-6.6",
            "862425225847c065e9d399c50751195c12acf69ef5ae3d25e3d808839ca03d39",
            "9.425: same upstream 99491 binary; calibrate a 6.1 boot.img first so the profile and ko-syms table exist",
        ),
        "6.6" to wacom(
            "6.6",
            sha256 = "862425225847c065e9d399c50751195c12acf69ef5ae3d25e3d808839ca03d39",
            note = "9.443: exp.c is byte-identical to upstream again; the only remaining delta is the ko-syms precheck, dropped so any calibrated kernel family can run. 9.444 puts back the tracefs outq disarm before the loader exec (NULL outq[0]/outq[1], otherwise uhid_char_release kfree()s the reclaimed 2k slot and the phone panics a second after ksu ready).",
        ),
    )

    /** 99491 链按族取二进制；族外回落 6.6（9.408 起不再设门）。 */
    fun wacomFor(family: String?): Payload? = WACOM[family ?: ""] ?: WACOM["6.6"]


}

/**
 * 一个可执行的提取动作：跑哪个载荷、带什么参数、什么标志算成功。
 *
 * steps 非空时表示“一键链”，按顺序跑完每一步。
 */
data class Mode(
    val id: String,
    val label: String,
    val target: Payload,
    val args: String = "",
    val successMarkers: List<String> = emptyList(),
    val timeoutSec: Long = 0L,
    val persists: Boolean = false,
    val note: String = "",
    val steps: List<String> = emptyList(),
) {
}

object Modes {
    // 9.688：98260 下架后，这两个 id 换成 99491 tracefs 链（ExtractEngine 只认 id，
    // 具体动作由 runSingle 无条件走 runEk99491tracefsChain，args / successMarkers / timeout
    // 只用于日志与步进显示）。
    private val wacom = Payloads.WACOM["6.6"]!!

    val ALL: List<Mode> = listOf(
        Mode(
            "extract_wacom",
            "③ 提取 root · 99491 tracefs → KernelSU",
            wacom,
            args = "tracefs",
            successMarkers = listOf("[+] ksu ready", "KSU_LOADED"),
            timeoutSec = 600,
            persists = true,
            note = "tracefs/wacom UAF → cred patch → 管理器 ksud late-load。",
        ),
        Mode(
            "chain_99491",
            "★ 一键：提取（99491 tracefs）",
            wacom,
            timeoutSec = 0,
            persists = true,
            note = "9.688 起 98260 已下架，这一条是引擎里唯一的链。",
            steps = listOf("extract_wacom"),
        ),
    )

    fun byId(id: String): Mode = ALL.first { it.id == id }
}
