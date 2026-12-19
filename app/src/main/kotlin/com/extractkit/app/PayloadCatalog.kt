package com.extractkit.app

/** 随 APK 打包的 payload（assets/payload 下），sha256 与上游 assets/SHA256SUMS 一致。 */
data class Payload(
    val name: String,
    val asset: String,
    val sha256: String,
    val note: String,
)

object Payloads {
    // name 同时被当作设备侧文件名，必须是可读标识而不是某个旧二进制的 sha。
    // 9.281：整包回到 9.213 的字节（那是本机真机唯一成功过的一套）。
    // 9.516（用户 m19893）：全族只留这一份 —— 它不带 EXPECT_FAMILY 闸门，结构偏移
    // 全部来自 device.cfg（内置表 / 本机标定），6.1/6.6/6.12/6.18 跑同一个文件；
    // 9.681（用户 m09180）：族内字节（-6.6 / -6.12 / -adaptive）全部下架，全内核只跑这一个文件。
    // 表外内核没有 cfg，会在 NO_CFG 闸门被挡下，不会拿 6.6 常量去打别的内核。
    val UID0 = Payload(
        "ek98260",
        "payload/ek98260",
        "2e2f67efb508db1efa1651997c26dc2f354a0964ca57374dacc369abac8dbcdd",
        "静态 arm64，POSIX timer UAF → fake cred → ksud late-load（9.213 真机成功字节）",
    )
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
        // 另编一份二进制：同一份 127,224 B 走这个别名条目，常量由 WacomBuiltin 里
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

    // 9.681（用户 m09180「所有内核使用一套 payload」）：族分支整体退役 ——
    // ek98260-6.6 / -6.12 / -6.12-adaptive 三份族内字节已从 assets 删除，路由表随之删空。
    // 依据：9.679 真机（6.6.89-android15）用 9.188 代 6.6 族字节 4/4 plant miss（burst hit=0、
    // stream miss），同一台机 9.29 的老字节 3/3 hit=1 —— 族字节不比 [UID0] 强，只会分流。
    // 现在形态差异全部交给 device.cfg；没有 cfg 的内核在 NO_CFG 闸门被挡下。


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
    val ALL: List<Mode> = listOf(
        Mode(
            "extract_uid0",
            "③ 提取 root · uid0 fake → KernelSU",
            Payloads.UID0,
            args = "fake",
            successMarkers = listOf(Verdict.MARKER_CHILD_UID0, "[+] ksu ready", "KSU_LOADED"),
            timeoutSec = 420,
            persists = true,
            note = "fake cred + 补 SELinux + ksud late-load。成功后 exploit 进程会驻留，别 kill。",
        ),
        Mode(
            "chain_uid0",
            "★ 一键：提取（uid0）",
            Payloads.UID0,
            timeoutSec = 0,
            persists = true,
            note = "9.146 起写前检查由 payload 自行完成。",
            steps = listOf("extract_uid0"),
        ),
    )

    fun byId(id: String): Mode = ALL.first { it.id == id }
}
