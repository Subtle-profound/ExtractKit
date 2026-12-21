package com.extractkit.app

/**
 * EK-99235（tracefs hist field_var UAF）的内置内核表。
 *
 * 资产位置：assets/payload/ek99235/profiles/ek99235-g<token>.profile
 * 生成来源：analysis/symtool.py（七个 tracefs/写原语链接取镜像 kallsyms，结构偏移取 BTF）
 * 维护流程：同 Ek53361Table —— symtool → 拷 profile → 本表追加 → gen-sums → 单测。
 *
 * Support 只是成熟度标签：VERIFIED = 本内核 kallsyms/BTF 精确解出且仅静态核验；
 * CANDIDATE = 同族模板近似；TESTED = 真机整链通过（目前没有）。
 */
internal object Ek99235Table {

    enum class Support {
        CANDIDATE,
        VERIFIED,
        TESTED,
    }

    data class Entry(
        val token: String,
        val release: String,
        val file: String,
        val support: Support = Support.VERIFIED,
        /** 随包是否有同 token 的 ek53361 KASLR profile（缺则默认算不出 slide）。 */
        val bundledKaslr: Boolean = true,
    )

    enum class Readiness {
        READY,
        NEEDS_KASLR,
        NEEDS_CALIBRATION,
    }

    private const val DIR = "payload/ek99235/profiles"

    /** 缺随包 KASLR profile 的 token；当前全量随包，保留这个钩子供裁剪资产时使用。 */
    val NO_BUNDLED_KASLR: Set<String> = emptySet()

    val ENTRIES: List<Entry> = listOf(
        Entry("g082e5a98dac1", "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k", "ek99235-g082e5a98dac1.profile", Support.VERIFIED),
        Entry("g08de1e2b38ba", "6.1.157-android14-11-g08de1e2b38ba", "ek99235-g08de1e2b38ba.profile", Support.VERIFIED),
        Entry("g0908354dac1b", "6.6.118-android15-8-g0908354dac1b-ab16143355-4k", "ek99235-g0908354dac1b.profile", Support.VERIFIED),
        Entry("g142ddad31e60", "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "ek99235-g142ddad31e60.profile", Support.VERIFIED),
        Entry("g160d27909d27", "6.6.139-android15-8-g160d27909d27-abogki586174352-4k", "ek99235-g160d27909d27.profile", Support.VERIFIED),
        Entry("g1717db422626", "6.6.30-android15-8-g1717db422626-abogki388572729-4k", "ek99235-g1717db422626.profile", Support.VERIFIED),
        Entry("g17aaa32c57d4", "6.1.157-android14-11-g17aaa32c57d4", "ek99235-g17aaa32c57d4.profile", Support.VERIFIED),
        Entry("g19a495a97bff", "6.1.157-android14-11-g19a495a97bff", "ek99235-g19a495a97bff.profile", Support.VERIFIED),
        Entry("g2646292297b1", "6.1.157-android14-11-g2646292297b1", "ek99235-g2646292297b1.profile", Support.VERIFIED),
        Entry("g3306a328b7be", "6.1.157-android14-11-g3306a328b7be", "ek99235-g3306a328b7be.profile", Support.VERIFIED),
        Entry("g3cb4124251e1", "6.1.157-android14-11-maybe-dirty", "ek99235-g3cb4124251e1.profile", Support.VERIFIED),
        Entry("g42fcf008ff5c", "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k", "ek99235-g42fcf008ff5c.profile", Support.VERIFIED),
        Entry("g52c266270871", "6.1.128-android14-11-g52c266270871", "ek99235-g52c266270871.profile", Support.VERIFIED),
        Entry("g554929766a0d", "6.6.118-android15-8-g554929766a0d-abogki544555896-4k", "ek99235-g554929766a0d.profile", Support.VERIFIED),
        Entry("g5fd39602326e", "6.12.69-android16-6-g5fd39602326e-ab16372235-4k", "ek99235-g5fd39602326e.profile", Support.VERIFIED),
        Entry("g6cd3806ca286", "5.15.197-g6cd3806ca286-dirty", "ek99235-g6cd3806ca286.profile", Support.VERIFIED),
        Entry("g890797cbdad4", "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k", "ek99235-g890797cbdad4.profile", Support.VERIFIED),
        Entry("g893e848657cc", "6.6.118-android15-8-g893e848657cc-4k", "ek99235-g893e848657cc.profile", Support.VERIFIED),
        Entry("g8ad5c88ab453", "6.1.157-android14-11-g8ad5c88ab453", "ek99235-g8ad5c88ab453.profile", Support.VERIFIED),
        Entry("ga812a1946391", "6.6.118-android15-8-ga812a1946391-abogki576098434-4k", "ek99235-ga812a1946391.profile", Support.VERIFIED),
        Entry("gaaa383620ebf", "6.1.157-android14-11-gaaa383620ebf", "ek99235-gaaa383620ebf.profile", Support.VERIFIED),
        Entry("gce4c681b9fb2", "6.1.157-android14-11-gce4c681b9fb2", "ek99235-gce4c681b9fb2.profile", Support.VERIFIED),
        Entry("gce4e205aeafb", "6.1.157-android14-11-gce4e205aeafb", "ek99235-gce4e205aeafb.profile", Support.VERIFIED),
        Entry("gd1cdcc28f0f7", "5.15.194-android13-8-gd1cdcc28f0f7", "ek99235-gd1cdcc28f0f7.profile", Support.VERIFIED),
        Entry("gdb3dc12cc397", "6.1.128-android14-11-gdb3dc12cc397", "ek99235-gdb3dc12cc397.profile", Support.VERIFIED),
        Entry("gdf8d34cadbf7", "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek99235-gdf8d34cadbf7.profile", Support.VERIFIED),
        Entry("ge59d9bc7b81b", "6.6.30-android15-8-ge59d9bc7b81b-4k", "ek99235-ge59d9bc7b81b.profile", Support.VERIFIED),
        Entry("geea2a15bc40e", "6.1.157-android14-11-geea2a15bc40e", "ek99235-geea2a15bc40e.profile", Support.VERIFIED),
        Entry("gf17133276a57", "6.6.118-android15-8-gf17133276a57-abogki518694926-4k", "ek99235-gf17133276a57.profile", Support.VERIFIED),
    )

    fun tokenOf(kernel: String?): String? =
        Regex("g[0-9a-f]{12}").find(kernel.orEmpty())?.value

    fun forKernel(kernel: String?): Entry? {
        if (kernel.isNullOrEmpty()) return null
        tokenOf(kernel)?.let { t -> return ENTRIES.firstOrNull { it.token == t } }
        return ENTRIES.firstOrNull { RelMatch.same(it.release, kernel) }
    }

    fun assetPath(e: Entry): String = "$DIR/${e.file}"

    fun readiness(
        kernel: String?,
        manualSlide: Boolean = false,
        localCalibrated: Boolean = false,
    ): Readiness {
        val e = forKernel(kernel)
        return when {
            e == null -> if (localCalibrated) Readiness.READY else Readiness.NEEDS_CALIBRATION
            manualSlide || e.bundledKaslr || localCalibrated -> Readiness.READY
            else -> Readiness.NEEDS_KASLR
        }
    }

    fun supportLabel(s: Support): String = when (s) {
        Support.TESTED -> "已适配（真机通过）"
        Support.VERIFIED -> "静态适配 · 待真机"
        Support.CANDIDATE -> "候选 · 需真机验证"
    }

    fun pretty(e: Entry): String {
        val cut = e.release.indexOf("-abogki")
        return if (cut > 0) e.release.substring(0, cut) else e.release
    }

    fun summary(): String = "内置 ${ENTRIES.size} 条 per-build profile"
}
