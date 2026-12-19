package com.extractkit.app

/**
 * EK-143204（第五条链）的内置 profile 表。
 *
 * 9.688（用户 m11708「把 143204 还原上游参数」）起，这一条链**只带上游作者自己发布的两份 profile**：
 * assets 里的文件与仓库 https://github.com/AwesomeHyper/CVE-2026-143204 的 profiles/ 目录逐字节相同，
 * 偏移与符号一个字符都没改；我们自己按 D:/boot 的 36 个镜像推导出来的 28 份 per-build profile 已全部下架。
 *
 * 选 profile 的规则仍是上游 uar 的语义：profile.c 里 strcmp(uname -r, profile.release) **整串**比对，
 * 差一个字符它就自己拒跑 —— 所以这里只认 release 全等，不做 token 匹配、不按 KMI 放宽。
 *
 * 覆盖面因此从 28 个 release 收缩到 2 个：vivo PD2618 的 6.12.58 gdf8d34、一加 PYB110 的 6.18.21 g5489049。
 * 其余内核（含本机 6.6.118-g554929766a0d）进链会被 ChainGate 直接拦下，不再白推 350 KB 的 uar。
 *
 * tested 全为 false：这两份 profile 只在作者自己的机器上跑通过，我们一台都没验证（verified 字段是上游的，不是我们的）。
 */
internal object Ek143204Table {

    data class Entry(
        /** uname -r 原串，必须与 profile 里的 release 逐字相同。 */
        val release: String,
        /** assets 下的文件名（profiles/ 目录内）。 */
        val file: String,
        /** 上游 profile 自带的 verified 字段：作者人工核过。 */
        val upstreamVerified: Boolean,
        /** 我们在自己机器上跑通过；143204 一条都没有。 */
        val tested: Boolean = false,
    )

    const val DIR = "payload/ek143204/profiles"

    val ENTRIES: List<Entry> = listOf(
        Entry("6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k", "ek143204-pd2618-gdf8d34.json", upstreamVerified = true),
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
        if (e.tested) "本机实测通过（tested=true）"
        else "上游发布 · 未在本机验证（verified=${if (e.upstreamVerified) 1 else 0}）"

    fun summary(): String =
        "内置 ${ENTRIES.size} 条上游 profile（${ENTRIES.map { kmiOf(it.release) }.distinct().sorted().joinToString("/")}）"
}
