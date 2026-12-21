package com.extractkit.app

/**
 * EK-53361 的内置内核表：一条 profile 绑一颗内核，按 uname -r 里的 build token 精确匹配。
 *
 * 资产位置：assets/payload/ek53361/profiles/ek53361-g<token>.profile
 * 生成来源：analysis/symtool.py（镜像 kallsyms 取绝对链接，同 KMI 模板取结构偏移）
 * 维护流程：新增内核 → symtool 生成 profile/ksyms → 拷进 assets → 本表追加一条 →
 *           tools/gen-sums.py --write → 跑 Ek53361TableTest / Ek53361SymTableCoverageTest
 *
 * tested=true 只代表真机跑通过；其余全部是离线静态标定。
 */
internal object Ek53361Table {

    data class Entry(
        val token: String,
        val release: String,
        val file: String,
        /** 真机整链通过（目前只有本机那一条）。 */
        val tested: Boolean = false,
        /** 管理器 .so 抽出的 ko 在该内核的未定义导入缺口；null = 没测。 */
        val bindMiss: Int? = null,
    )

    private const val DIR = "payload/ek53361/profiles"

    /** 本机实测跑通的那条。 */
    const val TESTED = "g554929766a0d"

    /** 现场生成的候选 profile 状态：未真机验证。 */
    const val CANDIDATE_STATUS = "未真机验证候选"

    fun statusLabel(e: Entry): String =
        if (e.tested) "本机实测通过（tested=true）"
        else "离线标定·未真机验证（tested=false，随包 profile）"

    val ENTRIES: List<Entry> = listOf(
        Entry("g082e5a98dac1", "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k", "ek53361-g082e5a98dac1.profile", tested = false, bindMiss = null),
        Entry("g08de1e2b38ba", "6.1.157-android14-11-g08de1e2b38ba", "ek53361-g08de1e2b38ba.profile", tested = false, bindMiss = null),
        Entry("g0908354dac1b", "6.6.118-android15-8-g0908354dac1b-ab16143355-4k", "ek53361-g0908354dac1b.profile", tested = false, bindMiss = null),
        Entry("g12ec16899c1d", "6.1.157-android14-11-g12ec16899c1d", "ek53361-g12ec16899c1d.profile", tested = false, bindMiss = null),
        Entry("g142ddad31e60", "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "ek53361-g142ddad31e60.profile", tested = false, bindMiss = null),
        Entry("g160d27909d27", "6.6.139-android15-8-g160d27909d27-abogki586174352-4k", "ek53361-g160d27909d27.profile", tested = false, bindMiss = null),
        Entry("g1717db422626", "6.6.30-android15-8-g1717db422626-abogki388572729-4k", "ek53361-g1717db422626.profile", tested = false, bindMiss = null),
        Entry("g17aaa32c57d4", "6.1.157-android14-11-g17aaa32c57d4", "ek53361-g17aaa32c57d4.profile", tested = false, bindMiss = null),
        Entry("g19a495a97bff", "6.1.157-android14-11-g19a495a97bff", "ek53361-g19a495a97bff.profile", tested = false, bindMiss = null),
        Entry("g2646292297b1", "6.1.157-android14-11-g2646292297b1", "ek53361-g2646292297b1.profile", tested = false, bindMiss = null),
        Entry("g3306a328b7be", "6.1.157-android14-11-g3306a328b7be", "ek53361-g3306a328b7be.profile", tested = false, bindMiss = null),
        Entry("g3cb4124251e1", "6.1.157-android14-11-maybe-dirty", "ek53361-g3cb4124251e1.profile", tested = false, bindMiss = null),
        Entry("g42fcf008ff5c", "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k", "ek53361-g42fcf008ff5c.profile", tested = false, bindMiss = null),
        Entry("g52c266270871", "6.1.128-android14-11-g52c266270871", "ek53361-g52c266270871.profile", tested = false, bindMiss = null),
        Entry("g554929766a0d", "6.6.118-android15-8-g554929766a0d-abogki544555896-4k", "ek53361-g554929766a0d.profile", tested = false, bindMiss = null),
        Entry("g5fd39602326e", "6.12.69-android16-6-g5fd39602326e-ab16372235-4k", "ek53361-g5fd39602326e.profile", tested = false, bindMiss = null),
        Entry("g6cd3806ca286", "5.15.197-g6cd3806ca286-dirty", "ek53361-g6cd3806ca286.profile", tested = false, bindMiss = null),
        Entry("g890797cbdad4", "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k", "ek53361-g890797cbdad4.profile", tested = false, bindMiss = null),
        Entry("g893e848657cc", "6.6.118-android15-8-g893e848657cc-4k", "ek53361-g893e848657cc.profile", tested = false, bindMiss = null),
        Entry("g8ad5c88ab453", "6.1.157-android14-11-g8ad5c88ab453", "ek53361-g8ad5c88ab453.profile", tested = false, bindMiss = null),
        Entry("ga812a1946391", "6.6.118-android15-8-ga812a1946391-abogki576098434-4k", "ek53361-ga812a1946391.profile", tested = false, bindMiss = null),
        Entry("gaaa383620ebf", "6.1.157-android14-11-gaaa383620ebf", "ek53361-gaaa383620ebf.profile", tested = false, bindMiss = null),
        Entry("gce4c681b9fb2", "6.1.157-android14-11-gce4c681b9fb2", "ek53361-gce4c681b9fb2.profile", tested = false, bindMiss = null),
        Entry("gce4e205aeafb", "6.1.157-android14-11-gce4e205aeafb", "ek53361-gce4e205aeafb.profile", tested = false, bindMiss = null),
        Entry("gd1cdcc28f0f7", "5.15.194-android13-8-gd1cdcc28f0f7", "ek53361-gd1cdcc28f0f7.profile", tested = false, bindMiss = null),
        Entry("gdb3dc12cc397", "6.1.128-android14-11-gdb3dc12cc397", "ek53361-gdb3dc12cc397.profile", tested = false, bindMiss = null),
        Entry("gdf8d34cadbf7", "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek53361-gdf8d34cadbf7.profile", tested = false, bindMiss = null),
        Entry("ge59d9bc7b81b", "6.6.30-android15-8-ge59d9bc7b81b-4k", "ek53361-ge59d9bc7b81b.profile", tested = false, bindMiss = null),
        Entry("geea2a15bc40e", "6.1.157-android14-11-geea2a15bc40e", "ek53361-geea2a15bc40e.profile", tested = false, bindMiss = null),
        Entry("gf17133276a57", "6.6.118-android15-8-gf17133276a57-abogki518694926-4k", "ek53361-gf17133276a57.profile", tested = false, bindMiss = null),
    )

    /** release 的前两段 KMI，例如 6.6.118-android15-… -> 6.6 */
    fun kmiOf(release: String): String =
        release.split("-").firstOrNull().orEmpty().split(".").take(2).joinToString(".")

    /** uname -r 里的 build token，例如 6.6.118-android15-8-g554929766a0d-abogki… -> g554929766a0d */
    fun tokenOf(kernel: String?): String? =
        Regex("g[0-9a-f]{12}").find(kernel.orEmpty())?.value

    fun forKernel(kernel: String?): Entry? {
        if (kernel.isNullOrEmpty()) return null
        tokenOf(kernel)?.let { t ->
            return ENTRIES.firstOrNull { it.token == t }
        }
        // 自编内核 banner 里没有 g<hash>，只能按 release 全串回落 —— 不猜、不按 KMI 放宽。
        return ENTRIES.firstOrNull { RelMatch.same(it.release, kernel) }
    }

    fun assetPath(e: Entry): String = "$DIR/${e.file}"

    /** 表里显示用的短 release：去掉 -abogki… 尾巴。 */
    fun pretty(e: Entry): String {
        val cut = e.release.indexOf("-abogki")
        return if (cut > 0) e.release.substring(0, cut) else e.release
    }

    fun summary(): String = "内置 ${ENTRIES.size} 条 per-build profile"
}
