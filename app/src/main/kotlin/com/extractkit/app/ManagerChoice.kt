package com.extractkit.app

/**
 * 根管理器选择结果。
 *
 * 这一层的存在理由：管理器包名最终会被 payload 当作 `ksud late-load --package-name`，
 * 一旦选错（比如同时装了 SukiSU 和 MilkSU，却永远取表里第一个），提权看似成功、
 * 实际驱动注册到了另一个管理器，用选中的那个打开就是「没越狱」。
 * 所以选择逻辑抽成纯函数，可测、可解释（reason 会打到日志里）。
 */
data class ManagerChoice(
    /** 最终会用哪个包名；null = 一个已知管理器都没装 */
    val pkg: String?,
    /** 展示名（未知包名回落包名本身） */
    val label: String,
    /** true = 自动检测，false = 用户手动指定 */
    val auto: Boolean,
    /** 当前设备上已安装的已知管理器（按内置表顺序） */
    val installed: List<String>,
    /** 给日志/界面的解释文案 */
    val reason: String,
) {
    /** 副标题文案：自动且装了多个时把数量说清楚，避免「为什么是它」 */
    val summary: String
        get() = when {
            pkg == null -> "未检测到 · 点这里手动选择"
            !auto -> "手动 · $label"
            installed.size > 1 -> "自动 · $label（共 ${installed.size} 个已装）"
            else -> label
        }
}

object ManagerChooser {

    const val REASON_MANUAL = "手动选择"
    const val REASON_MANUAL_UNKNOWN = "手动选择（非已知管理器）"
    const val REASON_ONLY = "自动检测（唯一已装）"
    const val REASON_NONE = "未检测到已知管理器"

    /**
     * @param override 用户长按「根管理器」手选的包名
     * @param installed 设备上已安装的包名集合
     * @param order 内置管理器的优先级顺序
     * @param labels 包名 → 展示名
     */
    fun choose(
        override: String?,
        installed: Collection<String>,
        order: List<String>,
        labels: Map<String, String>,
    ): ManagerChoice {
        val present = order.filter { installed.contains(it) }

        // 手动指定优先：只要它确实装着就尊重，哪怕不是已知管理器
        val manual = override?.takeIf { it.isNotBlank() && installed.contains(it) }
        if (manual != null) {
            val isKnown = order.contains(manual)
            return ManagerChoice(
                pkg = manual,
                label = labels[manual] ?: manual,
                auto = false,
                installed = present,
                reason = if (isKnown) REASON_MANUAL else REASON_MANUAL_UNKNOWN,
            )
        }

        if (present.isEmpty()) {
            return ManagerChoice(null, "", true, emptyList(), REASON_NONE)
        }

        val picked = present.first()
        val label = labels[picked] ?: picked
        val reason = if (present.size == 1) {
            REASON_ONLY
        } else {
            "自动检测（共 ${present.size} 个已装，用了 $label）"
        }
        return ManagerChoice(picked, label, true, present, reason)
    }

    /**
     * 53361 链选管理器（9.66x，用户 m03695 / m03701：解除白名单）。
     *
     * 注册已经交给管理器自己的 `ksud late-load --package-name`（内核走 late-load 的认领路径，
     * 由它读 packages.list）；链里不再猜 ko 有没有内置 `.dynamic_managers`，也不再写证书，
     * 所以这里不再限定品牌：[EK53361_MANAGERS] 从「准入名单」降级成**优先级**，
     * 内置顺序里已装的那家先上，用户手选的任何已装包名都直接用，一家都没有就回落到
     * 通用选择（例如只装了 KernelSU / MilkSU，同样能走完这条链）。
     *
     * @param override 用户手选的包名；已装即用它，不再校验是否属于已知家族
     * @return 永不为 null：最坏情况 pkg == null（本机一个候选都没有），reason 会说明；
     *         调用方不再需要 `?: choice` 兜底。
     */
    fun forEk53361(
        installed: Collection<String>,
        order: List<String>,
        labels: Map<String, String>,
        override: String? = null,
    ): ManagerChoice {
        val fam = EK53361_MANAGERS.filter { installed.contains(it) }
        val manual = override?.takeIf { it.isNotBlank() && installed.contains(it) }
        if (manual != null) {
            val label = labels[manual] ?: manual
            return ManagerChoice(
                pkg = manual,
                label = label,
                auto = false,
                installed = fam,
                reason = if (fam.contains(manual)) {
                    "53361 链手动指定 $label（已知家族）"
                } else {
                    "53361 链手动指定 $label（非已知家族，靠它自己的 ksud 注册）"
                },
            )
        }
        if (fam.isNotEmpty()) {
            val pkg = fam.first()
            val label = labels[pkg] ?: pkg
            return ManagerChoice(
                pkg = pkg,
                label = label,
                auto = true,
                installed = fam,
                reason = if (fam.size > 1) {
                    "53361 链自动（${fam.size} 个可用，用了 $label）"
                } else {
                    "53361 链自动（$label）"
                },
            )
        }
        val any = choose(null, installed, order, labels)
        if (any.pkg == null) return any.copy(reason = "53361 链：本机没有可用的管理器候选")
        return any.copy(reason = "53361 链自动 · ${any.reason}（非已知家族，靠它自己的 ksud 注册）")
    }

    /** 53361 链的**优先级**顺序（9.66x 起不再是准入名单）：都装了就先试 Nova，再 SukiSU，再 KowSU */
    val EK53361_MANAGERS = listOf(
        "com.sukisu.nova",
        "com.sukisu.ultra",
        "com.kowx712.supermanager",
    )

    /**
     * 99491 tracefs raw 链只使用官方 KernelSU 的 ko / ksud，管理器也只认官方包。
     * 其它 KSU 衍生管理器、未知包名和旧的手动选择都不得泄漏到这条链的自动选择或列表中。
     */
    const val TRACEFSRAW_MANAGER = "me.weishu.kernelsu"
    val TRACEFSRAW_MANAGERS = listOf(TRACEFSRAW_MANAGER)

    /** raw 链的限定选择：只返回官方 KernelSU；其它管理器无论是否安装、是否手选都不算候选。 */
    fun forTracefsRaw(
        installed: Collection<String>,
        labels: Map<String, String>,
        override: String? = null,
    ): ManagerChoice {
        val manual = override?.takeIf { it == TRACEFSRAW_MANAGER }
        val onlyKernelSu = mapOf(TRACEFSRAW_MANAGER to (labels[TRACEFSRAW_MANAGER] ?: "KernelSU"))
        val picked = choose(manual, installed, TRACEFSRAW_MANAGERS, onlyKernelSu)
        val why = when {
            picked.pkg == null -> "raw 链限定 KernelSU 管理器（未安装）"
            picked.auto -> "raw 链限定 KernelSU 管理器（已安装）"
            else -> "raw 链手动指定 KernelSU 管理器"
        }
        return picked.copy(reason = why)
    }
}
