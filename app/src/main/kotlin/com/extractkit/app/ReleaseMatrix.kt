package com.extractkit.app

/**
 * 内核 release -> 内核族（"6.1" / "6.6" / "6.12" / "6.18"）的映射。
 *
 * 9.516（用户 m19893）起 payload 全族统一成一份 assets/payload/ek98260，
 * 这里只剩展示与分组用途：主页文案、内置内核表分组、日志。
 *
 * 只取 主.次 两段，补丁号/构建串不参与匹配 —— 5.10.252-android12-9-g... 截成
 * 5.10.252 就永远匹配不到 5.10，这个坑 9.66 踩过。
 */
object ReleaseMatrix {

    /** 编译期有分支 payload 的四支（顺序即界面上从旧到新）。5.10 / 5.15 已退役（m16661：从未真机成功）。 */
    val FAMILIES: List<String> = listOf("6.1", "6.6", "6.12", "6.18")

    /**
     * 唯一有真镜像标定过的分支：6.6.118-android15-8-g554929766a0d-…-4k（PPG-AN00）。
     * 其余三支只有 family_defaults.h 里按结构布局推出来的默认 —— 6.6 的 kallsyms
     * 地址对它们是错的，所以那些分支编出来的 payload 把文本符号地址全置 0，
     * 运行时自动退 offsets-only，直到设备上给了 device.cfg。
     */
    const val CALIBRATED: String = "6.6"

    /** 这一支的常量是不是实测标定过的（不是推出来的）。 */
    fun isCalibrated(family: String?): Boolean = family == CALIBRATED

    private val VERSION = Regex("""(\d{1,3})\.(\d{1,3})""")

    /**
     * release 里能解析出「主.次」两段数字就返回它，否则 null。
     *
     * uname -r 的形式是 <版本>-<android 分支>-<提交/CI 号>，版本号在第一位；
     * 前面带杂字符（例如 "Linux version "）也不受影响。
     */
    fun majorMinor(release: String?): String? {
        val text = release?.trim().orEmpty()
        if (text.isEmpty()) return null
        val m = VERSION.find(text) ?: return null
        return m.groupValues[1] + "." + m.groupValues[2]
    }

    /**
     * 命中内置四支时返回分支名；没命中返回 null（调用方回落到原来的字面版 payload）。
     *
     * 6.6.118-android15-8-... 与 6.1.138-android14-11-... 都按主.次匹配，与具体
     * build 无关 —— 同一分支内各 build 的结构偏移由 device.cfg 提供。
     */
    fun familyOf(release: String?): String? {
        val mm = majorMinor(release) ?: return null
        return FAMILIES.firstOrNull { it == mm }
    }

    /** 给日志用的一句话：命中哪支 / 为什么没命中。 */
    fun describe(release: String?): String {
        val mm = majorMinor(release)
        if (mm == null) return "cannot parse major.minor from release (" + (release ?: "empty") + ")"
        val fam = familyOf(release)
        if (fam == null) {
            return "kernel " + mm + " outside family matrix (built: " +
                FAMILIES.joinToString("/") + "); no profile -> NO_CFG"
        }
        return "kernel " + mm + " -> family " + fam +
            if (fam == CALIBRATED) " (calibrated)"
            else " (uncalibrated: falls back to offsets-only without device.cfg)"
    }
}
