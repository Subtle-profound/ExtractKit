package com.extractkit.app

import android.content.Context
import java.security.MessageDigest

/**
 * 9.354: 99491 profiles derived offline from kernels we actually own.
 *
 * Each entry pins the exact `uname -r` string the payload compares against plus the JSON
 * that the 9.353 calibration pipeline produced from that build's boot.img (BTF structure
 * offsets + kallsyms addresses + the cred allocation call site). Shipping them in assets
 * means the chain runs on these builds without the user importing a boot.img first.
 *
 * Only put values here that came out of a real image for that exact release: a guessed
 * profile writes cred / input_dev with the wrong offsets and panics the phone.
 *
 * 9.406: the payload now compares builds by version + "-androidN" + "-g<hash>" only, so a
 * table derived from one local build also covers the same kernel image rebuilt with a
 * different -abogkiNNNNNNNNN-4k stamp. Entries below stay per exact uname string; a release
 * that is not listed is still reachable by calibrating that boot.img in-app (CalibrationModel
 * writes both the profile and the ko-syms table).
 */
internal object WacomBuiltin {
    internal data class Entry(
        val release: String,
        val asset: String,
        val size: Int,
        val sha256: String,
    )

    private const val DIR = "payload/ek99491tracefs/profiles/"

    internal val ENTRIES: List<Entry> = listOf(
        // HONOR PPG-AN00 6.6.118 g5549: the hand-verified original profile.
        Entry(
            "6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
            "payload/ek99491tracefs/ek99491tracefs-profile-6.6.json",
            3162,
            "5e6809b219280ce68d35d4a6c1fadb88a17db6da9d281de35059591c7beb70c2",
        ),
        // 6.6.118 ga812a19 (same family as g5549, different .data addresses).
        Entry(
            "6.6.118-android15-8-ga812a1946391-abogki576098434-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-ga812a1946391-abogki576098434-4k.json",
            3188,
            "d0630ed052c4b3de7888e39b190848678007b4d5c71f719a248cccaae091b8f0",
        ),
        // 9.505 (m17476 "适配所有链路"): 6.6.118 g0908354dac1b-ab16143355-4k — 用户提供的
        // boot (5).img（100,663,296 B，sha256 37484274…cbf1c47e，kernel 段与 boot (3).img 逐字节相同）。
        // 结构偏移取同支 6.6.118 模板并用本镜像 BTF 复核（cred 0xB8 / task_struct 0x12C0 /
        // k_itimer 0x108 / selinux_state 0x80），符号取 refdata/kallsyms_6.6.118-0908354dac1b.txt，
        // cred 分配点低 21 位由 prepare_creds+0x20 的 BL 返址 0xffffffc0800e4064 取得。
        // uhid_waitq_self(0x1178)/input 结构偏移与同镜像 53361 profile 逐项一致，可交叉校验。
        Entry(
            "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-g0908354dac1b-ab16143355-4k.json",
            3285,
            "6ca54cd0dbabcfd8e5a0b2e48ba80ed11cd563ae102bb5cf8e1a9497cbfdc19f",
        ),
        // 9.513（m18997）: AAK-AN00_11.0.0.125_6.6.139_boot.img（100,663,296 B，v4 头，raw arm64 Image，
        // kernel 段 sha256 3f2de73fb1269464…）。结构偏移用镜像自带 .BTF 逐项复核（cred 184 / sk_buff 240 /
        // uhid_device 9264 / input_dev 1632，与 6.6.118 一致），8 个 sym_* 全部取自该镜像 kallsyms。
        // 9.515（m19455 复核）: cred_site_low21 原是字符串 "244348"，引擎按数字读会拿不到；
        // 改成 int 后文件 3190 → 3187 B，sha 随之变，故此处同步。
        Entry(
            "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
            DIR + "ek99491tracefs-6.6.139-android15-8-g160d27909d27-abogki586174352-4k.json",
            3187,
            "db88ee6606eeb1ca5274212a2d94ebae9d5be2452eeb7890f6068215a5caf589",
        ),
        // 9.522（m20377）：boot_a_20261128_203158.img（100,663,296 B，raw arm64 Image，6.6.30-g1717db422626-abogki388572729-4k）。
        Entry(
            "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
            DIR + "ek99491tracefs-6.6.30-android15-8-g1717db422626-abogki388572729-4k.json",
            3187,
            "48b9eb1ff2b34928909f6cfb66bf3640c5e20d85553870571ad1d9e7de3f3fad",
        ),
        // 9.514（m19178）: boot (6).img 6.1.128-android14-11-gdb3dc12cc397（100,663,296 B，v4 头，
        // kernel_size 39,885,312，raw arm64 Image）。结构偏移沿用 6.1.128-g52c 模板并用本镜像 .BTF 复核
        // （cred 176：uid 4/euid 0x14/fsuid 0x1c/caps 0x38；sk_buff 248：head 0xd8/data 0xe0/users 0xec；
        // uhid_device 9264：waitq.self 0x1178 / worker 0x2400），8 个 sym_* 全部取自该镜像 kallsyms。
        // 该镜像 kallsyms 的 offsets 首地址比 names-4*num-8 再靠前 4 字节（整体会错位 1 个符号），
        // 解出后已用 linux_banner 落在 "Linux version 6.1.128-…" 与 __ksymtab 交叉校验。
        Entry(
            "6.1.128-android14-11-gdb3dc12cc397",
            DIR + "ek99491tracefs-6.1.128-android14-11-gdb3dc12cc397.json",
            3152,
            "cfe7609131a2341f1eaf9841dadb98eebb5d600d55aff2a1f4bbc9cbe5b3020f",
        ),
        // 6.6.89 g082e5a98dac1.
        Entry(
            "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k",
            DIR + "ek99491tracefs-6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k.json",
            3186,
            "9ea5982cbd394aeb82299eebf16259ee5b7cc71475dfee943432150b1b5ea968",
        ),
        // 6.12.58 gdf8d34cadbf7 (HONOR PPG-AN00 6.12 user boot.img): derived offline from that
        // image. Input_handle.handle_events / callback_head are 6.12 names and are read from BTF.
        Entry(
            "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
            DIR + "ek99491tracefs-6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.json",
            3189,
            "9d811c925c5323266930cf0006462b0b31c5eebb7b02f323c04c3c70c4f4cac9",
        ),
        // 6.12.58 g142ddad31e60: upstream FANXIAOCHAO profile, shipped verbatim with its ko-syms
        // table so a device on that exact build runs without importing a boot.img first.
        Entry(
            "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
            DIR + "ek99491tracefs-6.12.58-android16-6-g142ddad31e60-abogki576095858-4k.json",
            3213,
            "b184f8ee02fd77b2d367258533f5631b34ea841355a06bba78fa8b738c660eeb",
        ),
        // 6.12.69 g5fd39602326e: derived from the user-supplied boot_a.img (6.12.69, header v4,
        // lz4 legacy kernel) with the in-app pipeline run host-side: BTF 7,047,098 B, kallsyms
        // 127,049 symbols, base 0xffffffc080000000, 59 values derived, validate clean.
        Entry(
            "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
            DIR + "ek99491tracefs-6.12.69-android16-6-g5fd39602326e-ab16372235-4k.json",
            3179,
            "3d0f2608934b3ba6e757bc25d89890fb80cafbcc54e25cd1690325309cbc62b2",
        ),
        // 6.1.128 g52c266270871: cred is 176 B and uid sits at +4 on this generation.
        Entry(
            "6.1.128-android14-11-g52c266270871",
            DIR + "ek99491tracefs-6.1.128-android14-11-g52c266270871.json",
            3152,
            "87f6b63ae5448a2b244542e7c2c40fdec3854257e9748fb5bc47279118663944",
        ),
        // 6.1.157 g19a495a97bff.
        Entry(
            "6.1.157-android14-11-g19a495a97bff",
            DIR + "ek99491tracefs-6.1.157-android14-11-g19a495a97bff.json",
            3153,
            "222d5b4022a95af34a0084fddd2c3b090103926e6bc02c33515a34f03448e8ce",
        ),
        // 6.1.157 g8ad5c88ab453: derived offline from the user-supplied boot (4).img (header v4,
        // uncompressed arm64 Image at 4096). BTF present, kallsyms 103,487 symbols, base
        // 0xffffffc008000000, 58 values derived, validate clean; ko-syms 223 rows.
        Entry(
            "6.1.157-android14-11-g8ad5c88ab453",
            DIR + "ek99491tracefs-6.1.157-android14-11-g8ad5c88ab453.json",
            3152,
            "72ce55a1f44502e530276fa8221b0e8fafe864d8bc3217d0612c1d5ac2dfda75",
        ),
        // 9.523（m20582）：boot荣耀gt 112sp3.img 的 6.1.157-g08de1e2b38ba（sha256 76afb729…、
        // kernel 段 39,578,112 B）。BTF 137,342 类型、kallsyms 106,789 符号，全部离线解出；
        // cred_site_low21=1,007,940（prepare_creds+0x1c 处 bl 的返址低 21 位）。
        Entry(
            "6.1.157-android14-11-g08de1e2b38ba",
            DIR + "ek99491tracefs-6.1.157-android14-11-g08de1e2b38ba.json",
            3153,
            "de2a6598169566d785b05951d9e26d2b0602a55db23722d3c13952b646bcc8d5",
        ),
        // 9.587: boot_v970887.img 的 g17aaa32c57d4；wacom 105 键 profile 由同支 g08de 模板离线生成。
        Entry(
            "6.1.157-android14-11-g17aaa32c57d4",
            DIR + "6.1.157-android14-11-g17aaa32c57d4.json",
            3152,
            "3b3b314f27cbc603b3c42b7adabe62b226502624b74d5bfb3e19bcc42338e5d1",
        ),
        // 9.525（m20926）：用户给的 stock_boot_b.img 的 6.1.157-android14-11-g2646292297b1
        // （100,663,296 B，v4 头 header_size 1584，kernel 段 39,574,016 B sha256 84de5b000c4e…，
        // raw arm64 Image）。BTF 可用、kallsyms 106,609 条、base 0xffffffc008000000，58 个值离线
        // 解出、WacomCalib.validate 干净；结构偏移与同支 6.1 模板（cred 176 / sk_buff 248 /
        // uhid_device 9264）逐项一致，ko-syms 223 行 miss=0。
        Entry(
            "6.1.157-android14-11-g2646292297b1",
            DIR + "ek99491tracefs-6.1.157-android14-11-g2646292297b1.json",
            3152,
            "ed7e31df2ddb66704dc813fdd07f953dd0325f4f060d00e2f65330ec1e23c8ff",
        ),
        // 9.527（m21649）：boot_a (1).img 的 6.1.157-android14-11-gaaa383620ebf（100,663,296 B，
        // v4 头 header_size 1584，kernel 段 39,578,112 B sha256 fd37e9004575…，raw arm64 Image，
        // 就是 KLDA 日志里那颗 CGN-W00）。BTF 137,359 类型、kallsyms 103,490 条、base
        // 0xffffffc008000000；结构偏移全部沿用同支 6.1 模板并用本镜像 .BTF 逐项复核
        // （cred 176：uid 4 / euid 0x14 / fsuid 0x1c / caps 0x38；sk_buff 248：head 0xd8 /
        // data 0xe0 / users 0xec；uhid_device 9264：waitq.self 0x1178 / worker 0x2400；
        // input_dev 1608），7 个 sym_* 取自该镜像 kallsyms，cred_site_low21=581224
        // （prepare_creds+0x1c 处 bl 的返址 0xffffffc00808de68 低 21 位）。
        Entry(
            "6.1.157-android14-11-gaaa383620ebf",
            DIR + "ek99491tracefs-6.1.157-android14-11-gaaa383620ebf.json",
            3152,
            "fc1e1cce98f490e1429447745876dca01c7e72165d3c35a611d0e9009c03dc71",
        ),
        // 9.530（m23444）：boot (7).img 的 6.1.157-android14-11-g3306a328b7be（100,663,296 B，v4 头，
        // kernel 段 39,578,112 B sha256 d5c608710272fc75…）。BTF 137,342 类型、kallsyms 106,790 条、
        // base 0xffffffc008000000；58 个键由 WacomCalib.build 从本镜像 BTF/kallsyms 直接推出
        // （problems=0，仅 input_handle.events 缺失沿用模板值），cred 0xb0（uid 4/fsuid 0x1c/caps 0x38）
        // 与 g8ad5 同族。无真机，verified=0。
        Entry(
            "6.1.157-android14-11-g3306a328b7be",
            DIR + "ek99491tracefs-6.1.157-android14-11-g3306a328b7be.json",
            3153,
            "05c377d0e34f1d4edf4ff350eb898ce1fb93d2c0630083c729ae265e9b80a70e",
        ),
        // 9.534（m25143）：boot (8).img 的 6.1.157-android14-11-maybe-dirty（67,108,864 B，v4 头，
        // kernel 段 35,854,848 B sha256 84bacb4f45fd9711…）。banner 无 build token，release 全串匹配。
        // 7 个 sym_* 取自该镜像自解 kallsyms（103,136 条 / base 0xffffffc008000000），
        // cred_site_low21 = (prepare_creds+0x20) & 0x1FFFFF = 937764；BTF 复核 cred 0xb0 / sk_buff 0xf8 /
        // uhid_device 0x2430，与 g8ad5 同族。无真机，verified=0。
        Entry(
            "6.1.157-android14-11-maybe-dirty",
            DIR + "ek99491tracefs-6.1.157-android14-11-maybe-dirty.json",
            3148,
            "4eb55dc73838a96fe5969e13771c8b0bcda77b2a56b92d1b61213d7f9e03beb0",
        ),
    )

    /** Exact match only: the payload strcmp()s uname().release, so a prefix would deploy the wrong bytes. */
    internal fun forKernel(kernel: String): Entry? =
        ENTRIES.firstOrNull { RelMatch.same(it.release, kernel) }

    internal fun releases(): List<String> = ENTRIES.map { it.release }

    /** Read + verify. Any mismatch means table and bytes disagree, so return null instead of guessing. */
    internal fun bytes(ctx: Context, e: Entry): ByteArray? {
        val b = runCatching { ctx.assets.open(e.asset).use { it.readBytes() } }.getOrNull() ?: return null
        if (b.size != e.size) return null
        if (!sha256(b).equals(e.sha256, ignoreCase = true)) return null
        return b
    }

    private fun sha256(b: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(b)
        val sb = StringBuilder(d.size * 2)
        for (x in d) sb.append(String.format("%02x", x.toInt() and 0xff))
        return sb.toString()
    }
}