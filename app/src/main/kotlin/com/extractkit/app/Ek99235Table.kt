package com.extractkit.app

/**
 * EK-99235（tracefs hist field_var UAF）的内置内核表。
 *
 * 99235 是「按内核编出来的一串 tracefs/写原语绝对地址」链：trace_event_reg、
 * global_trace、named_triggers、trigger_hist_cmd、init_task、
 * ok_to_free_tracepoints、selinux_state。换一颗内核就全废，按 uname -r 的
 * build token（g<12hex>）精确匹配。
 *
 * 9.538：覆盖 D:\boot 去重内核 token。7 个 tracefs 链接全是 kallsyms
 * 绝对符号，从各内核 kallsyms 解出（g1717/gaaa3/g08de/g2646 用 banner 证实的
 * 原生 kallsyms；g3306/g52c2/g5fd3 按同族模板近似，需真机标定）。
 * 每条 profile 的 release 与 Ek53361Table 同 token 那条逐字相同。
 *
 * 9.644：不再把所有内置项同等地当作「已适配」——每条带显式 [Support] 与
 * [Entry.bundledKaslr]（是否存在随包 ek53361 KASLR profile）：
 *   - [Support.VERIFIED]：profile 的 7 链接 / 布局来自本内核自己的 kallsyms/BTF，
 *     仅完成静态核验（没有真机整链通过记录），因此不等于 [Support.TESTED]。
 *   - [Support.CANDIDATE]：注释/台账里自称「同族模板近似」或布局 inherited，
 *     需真机标定验证。
 *   - [Support.TESTED]：真机整链通过后才可升级；现有资产与注释没有给出任何一条
 *     99235 真机整链通过证据，故目前全部条目都不是 TESTED。
 *   - 缺 KASLR：g52c266270871 与 g5fd39602326e 没有随包 53361 KASLR profile，
 *     默认 UI 调用（slideHex=null）会在 Ek99235.run 启动前以 EK99235_NO_KASLR 快速失败；
 *     必须先本地标定（kallsyms+BTF 锻造 kaslr profile）或手动传 slide。
 */
internal object Ek99235Table {

    /** 单条内置 profile 的验证成熟度（与注释/README 的措辞一一对应）。 */
    enum class Support {
        /** 注释/README 明确写明「同族模板近似」或「inherited，待补镜像单独核验」。 */
        CANDIDATE,
        /** 本内核 kallsyms/BTF 精确解出，仅静态核验。 */
        VERIFIED,
        /** 真机整链通过（目前无任何条目达到）。 */
        TESTED,
    }

    data class Entry(
        val token: String,
        val release: String,
        val file: String,
        val support: Support = Support.VERIFIED,
        /** 随包是否有同 token 的 ek53361 KASLR profile（缺则默认无法算 slide）。 */
        val bundledKaslr: Boolean = true,
    )

    /** 一次调用（内核 + 可选手动 slide）下的就绪结论；纯函数，供 UI/日志/单测共用。 */
    enum class Readiness {
        /** 开箱可跑：随包有 KASLR profile，或调用者手动给了 slide。 */
        READY,
        /** 有 99235 profile 但缺 KASLR：需本地标定锻造 kaslr profile，或手动 slide。 */
        NEEDS_KASLR,
        /** 内核不在内置表：需本机标定生成 99235 profile（同时可锻造 kaslr profile）。 */
        NEEDS_CALIBRATION,
    }

    private const val DIR = "payload/ek99235/profiles"

    /** 缺随包 KASLR profile 的两条内置项（保持 18 条不变，只是明确标注不可开箱跑）。 */
    val NO_BUNDLED_KASLR: Set<String> = setOf("g52c266270871", "g5fd39602326e")

    private val Y = Support.VERIFIED
    private val C = Support.CANDIDATE

    val ENTRIES: List<Entry> = listOf(
        Entry("g554929766a0d", "6.6.118-android15-8-g554929766a0d-abogki544555896-4k", "ek99235-g554929766a0d.profile", Y),
        Entry("ga812a1946391", "6.6.118-android15-8-ga812a1946391-abogki576098434-4k", "ek99235-ga812a1946391.profile", Y),
        Entry("g0908354dac1b", "6.6.118-android15-8-g0908354dac1b-ab16143355-4k", "ek99235-g0908354dac1b.profile", Y),
        Entry("g082e5a98dac1", "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k", "ek99235-g082e5a98dac1.profile", Y),
        // 9.623 README：缺本地镜像，沿用同 6.1.157 g17aaa 的 BTF 布局并标注 inherited，待补镜像单独核验。
        Entry("g19a495a97bff", "6.1.157-android14-11-g19a495a97bff", "ek99235-g19a495a97bff.profile", C),
        Entry("g8ad5c88ab453", "6.1.157-android14-11-g8ad5c88ab453", "ek99235-g8ad5c88ab453.profile", Y),
        Entry("gdf8d34cadbf7", "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek99235-gdf8d34cadbf7.profile", Y),
        Entry("gdb3dc12cc397", "6.1.128-android14-11-gdb3dc12cc397", "ek99235-gdb3dc12cc397.profile", Y),
        Entry("g160d27909d27", "6.6.139-android15-8-g160d27909d27-abogki586174352-4k", "ek99235-g160d27909d27.profile", Y),
        Entry("g1717db422626", "6.6.30-android15-8-g1717db422626-abogki388572729-4k", "ek99235-g1717db422626.profile", Y),
        Entry("gaaa383620ebf", "6.1.157-android14-11-gaaa383620ebf", "ek99235-gaaa383620ebf.profile", Y),
        Entry("g08de1e2b38ba", "6.1.157-android14-11-g08de1e2b38ba", "ek99235-g08de1e2b38ba.profile", Y),
        Entry("g17aaa32c57d4", "6.1.157-android14-11-g17aaa32c57d4", "ek99235-g17aaa32c57d4.profile", Y),
        Entry("g2646292297b1", "6.1.157-android14-11-g2646292297b1", "ek99235-g2646292297b1.profile", Y),
        // 旧注释：g3306/g52c2/g5fd3 按同族模板近似，需真机标定。
        Entry("g3306a328b7be", "6.1.157-android14-11-g3306a328b7be", "ek99235-g3306a328b7be.profile", C),
        Entry("g52c266270871", "6.1.128-android14-11-g52c266270871", "ek99235-g52c266270871.profile", C, bundledKaslr = false),
        Entry("g5fd39602326e", "6.12.69-android16-6-g5fd39602326e-ab16372235-4k", "ek99235-g5fd39602326e.profile", C, bundledKaslr = false),
        // 9.571（用户 m02322）：g893e848657cc（6.6.118-android15-8-g893e848657cc-4k，
        // C:/Users/Admin/Downloads/boot.img，64MB v4 头、gzip kernel 段 34,855,424 B）。
        // 七键全从 kallsyms（113142 符号）精确解出；配套 ek53361-g893e848657cc.profile 供
        // Ek99235.kt 下发 kaslrleak.profile 算 slide（worker 序言 paciasp+stp 已字节核实）。
        Entry("g893e848657cc", "6.6.118-android15-8-g893e848657cc-4k", "ek99235-g893e848657cc.profile", Y),
        // 9.651：两张独立 5.15 镜像的七条绝对链接来自各镜像原生 kallsyms，25 个字段来自各自 .BTF；
        // 随包 53361 profile 同时提供 kaslrleak。仅静态核验，尚无对应真机整链通过记录。
        Entry("gd1cdcc28f0f7", "5.15.194-android13-8-gd1cdcc28f0f7", "ek99235-gd1cdcc28f0f7.profile", Y),
        Entry("g6cd3806ca286", "5.15.197-g6cd3806ca286-dirty", "ek99235-g6cd3806ca286.profile", Y),
        // 9.652：g142ddad31e60（6.12.58-android16-6，用户提供的 abogki576095858-4k 镜像）。
        // 七条链接逐一名查自身 kallsyms，25 个布局字段由自身 BTF 复核；随包 53361 profile 提供 KASLR。
        // 只做离线静态核验，未做真机整链，保持 VERIFIED（不是 TESTED）。
        Entry("g142ddad31e60", "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "ek99235-g142ddad31e60.profile", Y),
    )

    fun tokenOf(kernel: String?): String? =
        Regex("g[0-9a-f]{12}").find(kernel.orEmpty())?.value

    fun forKernel(kernel: String?): Entry? {
        if (kernel.isNullOrEmpty()) return null
        tokenOf(kernel)?.let { t -> return ENTRIES.firstOrNull { it.token == t } }
        return ENTRIES.firstOrNull { RelMatch.same(it.release, kernel) }
    }

    fun assetPath(e: Entry): String = "$DIR/${e.file}"

    /**
     * 纯函数就绪判定（与 Ek99235.kaslrGate 同口径）：
     *   - 表内：manualSlide 或随包 kaslr profile 直接 READY；缺随包 kaslr 时，
     *     本地已标定（localCalibrated=true，可现场锻造 kaslr profile）也 READY，否则 NEEDS_KASLR。
     *   - 表外：没有内置 99235 profile，只有本地已标定才 READY，否则 NEEDS_CALIBRATION
     *     （手动 slide 不能替代 99235 profile 本身）。
     */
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

    /** 给 UI/日志用的短标签，与 [Support] 一一对应；"已适配" 只留给真机整链通过（TESTED）。 */
    fun supportLabel(s: Support): String = when (s) {
        Support.TESTED -> "已适配（真机通过）"
        Support.VERIFIED -> "静态适配 · 待真机"
        Support.CANDIDATE -> "候选 · 需真机验证"
    }

    /** 表里显示用的短 release：去掉 -abogki… 尾巴。 */
    fun pretty(e: Entry): String {
        val cut = e.release.indexOf("-abogki")
        return if (cut > 0) e.release.substring(0, cut) else e.release
    }

    fun summary(): String = "内置 ${ENTRIES.size} 条 per-build profile"
}