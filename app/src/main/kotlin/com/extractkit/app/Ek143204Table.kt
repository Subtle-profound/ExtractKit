package com.extractkit.app

/**
 * EK-143204（第五条链）的内置内核表。
 *
 * 与 53361 最大的差别是选 profile 的规则：上游 uar 的 profile.c 用
 * `strcmp(uname -r, profile.release)` **整串**比对，差一个字符就直接拒跑，
 * 所以这里只认 release 全等 —— 不做 token 前缀匹配、不按 KMI 放宽，
 * 也不像 [RelMatch] 那样容忍 git hash 之后的后缀差异。
 *
 * 条目来源：tools 里 `_survey143/survey.py` 解包 D:/boot 全部 36 个镜像，
 * 逐图取 kallsyms（`sym_*` 五个符号）与镜像自带 BTF（结构偏移）生成 profile，
 * 命名 `ek143204-g<12hex>.json`（自编内核没有 g 前缀则用自拟名）。
 *
 * tested 全为 false：本轮没有任何一台设备跑通 143204 链（真机验证仍是 0），
 * verified 字段在 profile 里也都是 0（上游语义：人工核过的 profile 才是 1）。
 *
 * 覆盖：5.15 两条 / 6.1 十一条（6.1.128 两条 + 6.1.157 九条）/ 6.6 八条 / 6.12 五条。
 * 不覆盖：D:/boot 里那两张 5.4.295-qgki（无 BTF、5.4 族不在 143204 的 tcpi/BTF 假设内）。
 */
internal object Ek143204Table {

    data class Entry(
        /** uname -r 原串，必须与 profile 里的 release 逐字相同。 */
        val release: String,
        /** assets 下的文件名（profiles/ 目录内）。 */
        val file: String,
        /** 真机跑通过；143204 目前一条都没有。 */
        val tested: Boolean = false,
    ) {
        val token: String get() = tokenOf(release) ?: release
    }

    const val DIR = "payload/ek143204/profiles"

    val ENTRIES: List<Entry> = listOf(
        Entry("5.15.194-android13-8-gd1cdcc28f0f7", "ek143204-d1cdcc28f0f7.json"),
        Entry("5.15.197-g6cd3806ca286-dirty", "ek143204-dirty.json"),
        Entry("6.1.128-android14-11-g52c266270871", "ek143204-52c266270871.json"),
        Entry("6.1.128-android14-11-gdb3dc12cc397", "ek143204-db3dc12cc397.json"),
        Entry("6.1.157-android14-11-g08de1e2b38ba", "ek143204-08de1e2b38ba.json"),
        Entry("6.1.157-android14-11-g17aaa32c57d4", "ek143204-17aaa32c57d4.json"),
        Entry("6.1.157-android14-11-g2646292297b1", "ek143204-2646292297b1.json"),
        Entry("6.1.157-android14-11-g3306a328b7be", "ek143204-3306a328b7be.json"),
        Entry("6.1.157-android14-11-g8ad5c88ab453", "ek143204-8ad5c88ab453.json"),
        Entry("6.1.157-android14-11-gaaa383620ebf", "ek143204-aaa383620ebf.json"),
        Entry("6.1.157-android14-11-gce4c681b9fb2", "ek143204-ce4c681b9fb2.json"),
        Entry("6.1.157-android14-11-gce4e205aeafb", "ek143204-ce4e205aeafb.json"),
        Entry("6.1.157-android14-11-geea2a15bc40e", "ek143204-eea2a15bc40e.json"),
        Entry("6.1.157-android14-11-maybe-dirty", "ek143204-maybe.json"),
        Entry("6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "ek143204-142ddad31e60.json"),
        Entry("6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k", "ek143204-42fcf008ff5c.json"),
        Entry("6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek143204-df8d34cadbf7.json"),
        Entry("6.12.69-android16-6-g5fd39602326e-ab16372235-4k", "ek143204-5fd39602326e.json"),
        Entry("6.12.81-android16-6-g890797cbdad4-abogki586174351-4k", "ek143204-890797cbdad4.json"),
        Entry("6.6.118-android15-8-g0908354dac1b-ab16143355-4k", "ek143204-0908354dac1b.json"),
        Entry("6.6.118-android15-8-g554929766a0d-abogki544555896-4k", "ek143204-554929766a0d.json"),
        Entry("6.6.118-android15-8-g893e848657cc-4k", "ek143204-893e848657cc.json"),
        Entry("6.6.118-android15-8-ga812a1946391-abogki576098434-4k", "ek143204-a812a1946391.json"),
        Entry("6.6.118-android15-8-gf17133276a57-abogki518694926-4k", "ek143204-f17133276a57.json"),
        Entry("6.6.139-android15-8-g160d27909d27-abogki586174352-4k", "ek143204-160d27909d27.json"),
        Entry("6.6.30-android15-8-g1717db422626-abogki388572729-4k", "ek143204-1717db422626.json"),
        Entry("6.6.30-android15-8-ge59d9bc7b81b-4k", "ek143204-e59d9bc7b81b.json"),
        Entry("6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k", "ek143204-082e5a98dac1.json"),
    )

    /** release 的前两段 KMI，例如 6.6.118-android15-… -> 6.6 */
    fun kmiOf(release: String): String =
        release.split("-").firstOrNull().orEmpty().split(".").take(2).joinToString(".")

    /** uname -r 里的 build token，例如 6.6.118-android15-8-g554929766a0d-abogki… -> g554929766a0d */
    fun tokenOf(kernel: String?): String? =
        Regex("g[0-9a-f]{12}").find(kernel.orEmpty())?.value

    /** 只做全串匹配：上游 uar 的 profile 选择就是 strcmp，差一个字符它自己会拒跑。 */
    fun forRelease(kernel: String?): Entry? {
        if (kernel.isNullOrEmpty()) return null
        // 不做 trim：上游 uar 用 strcmp 比 uname -r，带空白就该 miss（RunModel 取 kernel 时已 trim 过）。
        return ENTRIES.firstOrNull { it.release == kernel }
    }

    fun assetPath(e: Entry): String = "$DIR/${e.file}"

    /** 表里显示用的短 release：去掉 -abogki… 尾巴。 */
    fun pretty(e: Entry): String {
        val cut = e.release.indexOf("-abogki")
        return if (cut > 0) e.release.substring(0, cut) else e.release
    }

    fun statusLabel(e: Entry): String =
        if (e.tested) "本机实测通过（tested=true）" else "离线标定·未真机验证（tested=false，随包 profile）"

    fun summary(): String = "内置 ${ENTRIES.size} 条 per-build profile（${ENTRIES.map { kmiOf(it.release) }.distinct().sorted().joinToString("/")}）"
}
