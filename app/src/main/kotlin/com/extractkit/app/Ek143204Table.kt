package com.extractkit.app

/**
 * EK-143204（第五条链）的内置 profile 表。
 *
 * 9.690 起这张表恢复成「全内核覆盖」：29 条 profile，27 条本机生成 + 2 条上游发布。
 *
 * 来源一：本机生成（upstreamVerified = false）。按 D:/boot 的 36 份镜像离线推导，覆盖 5.15 / 6.1 / 6.6 / 6.12 / 6.18 五个 KMI；
 * 5.4.295-qgki 那两张镜像没有 BTF，无法派生结构偏移，不在表内。这些 profile 的字段与上游 42 键契约逐项相同，
 * 但 verified = 0：我们没有一台真机在上面跑通过（9.683–9.687 在本机 6.6.118 上死在这条链的过滤器预算上，
 * 与 profile 无关）。用不用得上由现场决定 —— 表存在的意义是「推得动就先试」，不是承诺能跑通。
 *
 * 来源二：上游发布（upstreamVerified = true）。与 https://github.com/AwesomeHyper/CVE-2026-143204 的 profiles/
 * 逐字节相同：vivo PD2618 的 6.12.58 gdf8d34、一加 PYB110 的 6.18.21 g5489049。前者是 6.12.58 这一条 release 的
 * 唯一权威版本，所以同 release 的本机生成件（ek143204-df8d34cadbf7.json）已删除，避免两张表对同一内核给出不同
 * phle_kobj_delta（上游 3424，我们只能填 0）。
 *
 * 已知不足：本机生成件里 phle_kobj_delta 一律 0 —— 这一项是「kobj - 门地址」的机型常量（由 vivo 的
 * module_sect_read 探针用），BTF 里推不出来。上游对 vivo 记的是 3424，OPPO 族是 0；所以 vivo 机器若在 gate
 * 阶段失败（GATE_FAIL verify phle=…），先怀疑这一项，而不是偏移表。
 *
 * 选 profile 的规则仍是上游 uar 的语义：profile.c 里 strcmp(uname -r, profile.release) **整串**比对，差一个
 * 字符它就自己拒跑 —— 所以这里只认 release 全等，不做 token 匹配、不按 KMI 放宽。表里没有的本机，走标定页：
 * 导入这颗内核的 boot.img，当场按 BTF + kallsyms 生成一份（存 files/ek143204/，运行期优先于本表）。
 *
 * tested 全为 false：上游那两条只在作者自己的机器上跑通过，我们一条都没实测。
 */
internal object Ek143204Table {

    data class Entry(
        /** uname -r 原串，必须与 profile 里的 release 逐字相同。 */
        val release: String,
        /** assets 下的文件名（profiles/ 目录内）。 */
        val file: String,
        /** 上游 profile 自带的 verified 字段：作者人工核过；本机生成件一律 false。 */
        val upstreamVerified: Boolean,
        /** 我们在自己机器上跑通过；143204 一条都没有。 */
        val tested: Boolean = false,
    )

    const val DIR = "payload/ek143204/profiles"

    val ENTRIES: List<Entry> = listOf(
        Entry("5.15.194-android13-8-gd1cdcc28f0f7", "ek143204-d1cdcc28f0f7.json", upstreamVerified = false),
        Entry("5.15.197-g6cd3806ca286-dirty", "ek143204-dirty.json", upstreamVerified = false),
        Entry("6.1.128-android14-11-g52c266270871", "ek143204-52c266270871.json", upstreamVerified = false),
        Entry("6.1.128-android14-11-gdb3dc12cc397", "ek143204-db3dc12cc397.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-g8ad5c88ab453", "ek143204-8ad5c88ab453.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-g08de1e2b38ba", "ek143204-08de1e2b38ba.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-g17aaa32c57d4", "ek143204-17aaa32c57d4.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-g3306a328b7be", "ek143204-3306a328b7be.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-g2646292297b1", "ek143204-2646292297b1.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-gaaa383620ebf", "ek143204-aaa383620ebf.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-gce4c681b9fb2", "ek143204-ce4c681b9fb2.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-gce4e205aeafb", "ek143204-ce4e205aeafb.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-geea2a15bc40e", "ek143204-eea2a15bc40e.json", upstreamVerified = false),
        Entry("6.1.157-android14-11-maybe-dirty", "ek143204-maybe.json", upstreamVerified = false),
        Entry("6.6.30-android15-8-g1717db422626-abogki388572729-4k", "ek143204-1717db422626.json", upstreamVerified = false),
        Entry("6.6.30-android15-8-ge59d9bc7b81b-4k", "ek143204-e59d9bc7b81b.json", upstreamVerified = false),
        Entry("6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k", "ek143204-082e5a98dac1.json", upstreamVerified = false),
        Entry("6.6.118-android15-8-g893e848657cc-4k", "ek143204-893e848657cc.json", upstreamVerified = false),
        Entry("6.6.118-android15-8-g0908354dac1b-ab16143355-4k", "ek143204-0908354dac1b.json", upstreamVerified = false),
        Entry("6.6.118-android15-8-g554929766a0d-abogki544555896-4k", "ek143204-554929766a0d.json", upstreamVerified = false),
        Entry("6.6.118-android15-8-ga812a1946391-abogki576098434-4k", "ek143204-a812a1946391.json", upstreamVerified = false),
        Entry("6.6.118-android15-8-gf17133276a57-abogki518694926-4k", "ek143204-f17133276a57.json", upstreamVerified = false),
        Entry("6.6.139-android15-8-g160d27909d27-abogki586174352-4k", "ek143204-160d27909d27.json", upstreamVerified = false),
        Entry("6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k", "ek143204-42fcf008ff5c.json", upstreamVerified = false),
        Entry("6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "ek143204-142ddad31e60.json", upstreamVerified = false),
        Entry("6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek143204-pd2618-gdf8d34.json", upstreamVerified = true),
        Entry("6.12.69-android16-6-g5fd39602326e-ab16372235-4k", "ek143204-5fd39602326e.json", upstreamVerified = false),
        Entry("6.12.81-android16-6-g890797cbdad4-abogki586174351-4k", "ek143204-890797cbdad4.json", upstreamVerified = false),
        Entry("6.18.21-android17-5-g5489049a8442-ab16881216-4k", "ek143204-pyb110-g5489049.json", upstreamVerified = true),
    )

    /** release 的前两段 KMI，例如 6.6.118-android15-… -> 6.6 */
    fun kmiOf(release: String): String =
        release.split("-").firstOrNull().orEmpty().split(".").take(2).joinToString(".")

    /** uname -r 里的 build token，例如 6.12.58-android16-6-gdf8d34cadbf7-… -> gdf8d34cadbf7 */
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
        when {
            e.tested -> "本机实测通过（tested=true）"
            e.upstreamVerified -> "上游发布 · 未在本机实测（verified=1）"
            else -> "本机按 BTF 生成 · 未实测（verified=0）"
        }

    /** 本机生成件数（表里两者的可信度不同，UI 与日志都要能分开说）。 */
    fun generatedCount(): Int = ENTRIES.count { !it.upstreamVerified }

    fun upstreamCount(): Int = ENTRIES.count { it.upstreamVerified }

    fun summary(): String =
        "内置 ${ENTRIES.size} 条 profile（${ENTRIES.map { kmiOf(it.release) }.distinct().sorted().joinToString("/")}；" +
            "上游 ${upstreamCount()} 条 + 本机生成 ${generatedCount()} 条）"
}
