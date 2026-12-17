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

    /**
     * 9.518（用户 m20101 / m20126）：98260 主链恢复按族取二进制。
     *
     * 9.516 曾把四族统一到 [UID0]，6.6 真机直接 panic：fam 这几份带 9.202 shim、
     * `[cfg] mode=symbols`、`stage %s verify failed; retry`，而 UID0 是 9.213 的老字节
     * （走 `[btf] device.cfg` + `--slide`），不是同一代程序，cfg 与流程也不配套。
     *
     * 6.1 按 m20126 的指示不在此表内 —— 它跑统一的 [UID0] 字节。
     */
    val FAM: Map<String, Payload> = mapOf(
        "6.6" to Payload(
            "ek98260-6.6", "payload/fam/ek98260-6.6",
            "29273996225875b603f2ac8e38f6e895eae8062b58e4657ff1396157e9f21444",
            "9.518: 98260 6.6 族字节（476,048 B，本机实测可用）",
        ),
        "6.12" to Payload(
            "ek98260-6.12", "payload/fam/ek98260-6.12",
            "955f0941406f82654dc63e80603b61b711ebcfe7143c2735671c2e08e9942496",
            "9.518: 98260 6.12 族字节（103,632 B）",
        ),
    )

    /**
     * 9.633: 6.12 族二进制只内置 4 条精确 release（payload/src/ek98260-6.12/kernel_profile.h，
     * strcmp 全串匹配）。表外 6.12 一律不路由到这份字节，回落通用 UID0（走标定 cfg）。
     * 6.18 从 FAM 移除：payload/fam/ek98260-6.18 是 EK-CORE 的另一套 CLI（--exec），
     * 不认 "fake" 参数，也吐不出 child report uid=0，故 6.18 与 6.1 一样走通用 UID0。
     */
    val FAM_612_RELEASES: Set<String> = setOf(
        "6.12.38-android16-5-gfde7767f6ef6-abogki481467632-4k",
        "6.12.58-android16-6-g3a7ac1674240-abogki541502914-4k",
        "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
        // 9.655: g142 真机暴露旧 98260 族字节的 ksu-patched.ko 读取 EACCES，
        // 迁到重建的 cfg-driven 候选（修复落盘权限并真正读取设备配置）。
    )

    /** 族内没有可用字节时返回 null，调用方回落到 [UID0]（6.1、6.18、表外 6.12 都是这条）。 */
    fun fam(family: String?, release: String? = null): Payload? {
        val f = family ?: return null
        if (f == "6.12" && release !in FAM_612_RELEASES) return null
        return FAM[f]
    }

    /**
     * 9.655: 98260 6.12 的 cfg-driven 候选（NDK r30 重新链接的独立 PIE，保留 main/check/wait CLI）。
     * 精确 release 白名单：g142（真机权限修复迁移）与 BSN-AN00（静态候选）。
     * 旧 FAM_612_RELEASES 中其余三条仍走 [FAM] 原字节，其余族完全不变。
     * 候选内含同一个 release 的未真机验证 adaptive profile（verified=0，trace 走运行时探测），
     * 常量全部来自 ConfigGen 发射的 EXKCFG01+EXKEXT01；ExtractEngine 仅在本轮确能发射 cfg 时选用。
     */
    val ADAPTIVE_612 = Payload(
        "ek98260-6.12-adaptive",
        "payload/fam/ek98260-6.12-adaptive",
        "1e1ada1cd8555ed7280d1044b7e54bcb5761fb5290a0e08248203bafacc2e2c2",
        "9.659: 98260 6.12 adaptive 候选（127,408 B；补 g142 目标模块缺失的 init_cred 映射，未解析符号诊断保留）",
    )

    /** 新候选的精确 release 白名单：g142（真机迁移）与 BSN-AN00，均为 ConfigGen 内置 profile。 */
    val ADAPTIVE_612_RELEASES: Set<String> = setOf(
        "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k",
        "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
    )

    /** 旧表不命中、且精确命中新候选 release 时才返回候选；其它任何输入返回 null（调用方回落旧路径）。 */
    fun adaptive612(family: String?, release: String?): Payload? {
        if (family != "6.12") return null
        if (release == null || release !in ADAPTIVE_612_RELEASES) return null
        if (release in FAM_612_RELEASES) return null
        return ADAPTIVE_612
    }

    /**
     * UID0 链的纯路由决定（ExtractEngine 与单测共用同一份真值）：
     * 1) 旧族表命中（6.6 任意、6.12 其余三条精确 release）→ 旧资产，有无 cfg 都一样；
     * 2) 否则仅当本轮确实有可发射 cfg 且精确命中 adaptive release → 新候选；
     * 3) 其余一律回落通用 UID0（与 9.653 之前完全一致）。
     */
    fun uidChain(family: String?, release: String?, hasCfg: Boolean): Payload {
        fam(family, release)?.let { return it }
        if (hasCfg) adaptive612(family, release)?.let { return it }
        return UID0
    }

    val CALIB = Payload(
        "calib",
        "payload/ek-calib",
        "1dc7f286bbde3059d7805b7e94785467998777d42ce7675b1166013f977b62a7",
        "只读标定 census（9.213 字节）",
    )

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
            "leak_uid0",
            "② 信息泄漏 · uid0 leak",
            Payloads.UID0,
            args = "leak",
            successMarkers = listOf(
                "leak-only run complete; 9.345 removes the three diagnostics that were quietly spending blind fires in the grab stage (the EV_ABS selftest, the per-round anchor probe and the control read all go through pc_write, so each cost a full spray round): the grab loop is upstream again and the only added output is a stderr copy of the got/want line",
            ),
            timeoutSec = 180,
            note = "9.374 rebuilds the payload from the published sources verbatim (exp.c, ko_patch.c, profile.h untouched) and replaces exactly one step, the module bootstrap: ksu_load_module_at no longer runs debug extract-binary + ko_patch + finit_module on a .ko we patched ourselves, it stages the ksud that ships inside the selected manager package and runs late-load --post-magica --package-name, so the module is loaded by the manager own loader and no ko offsets or slide reach it. The staged ksud comes from the profile lib path, or from the largest *.so in lib/arm64 when the manager renamed it, and a failed .ko extract no longer aborts the load. 129,408 B stripped.",
        ),
        Mode(
            "selftest_uid0",
            "② 写原语自测 · uid0 selftest",
            Payloads.UID0,
            args = "selftest",
            successMarkers = listOf("SELFTEST"),
            timeoutSec = 240,
            note = "把 8 字节零写打在自己进程的页上，验证原语是否成立（不会动别的进程）。",
        ),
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
