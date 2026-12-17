package com.extractkit.app

/**
 * 标定名单的内核匹配（原 ghost 链的 ghost_map_pick 判据，ghost 链删除后只剩 wacom 用）。
 *
 * 判据：名单项必须是 uname -r 的前缀，且紧随其后的字符是 '-' 或字符串结束。
 * 命中不了就返回 null —— 调用方必须拒跑，绝不允许拿别的 build 的常量顶替
 * （写错 .data 会直接 Oops，panic_on_oops=1 整机重启）。
 */
internal object CalibMatch {
    fun profileFor(kernel: String, known: Set<String>): String? {
        if (kernel.isEmpty()) return null
        return known.firstOrNull { k ->
            k.isNotEmpty() && kernel.length >= k.length && kernel.startsWith(k) &&
                (kernel.length == k.length || kernel[k.length] == '-')
        }
    }
}
