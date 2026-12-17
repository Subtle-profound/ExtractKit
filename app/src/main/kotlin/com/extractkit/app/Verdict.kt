package com.extractkit.app

/**
 * 「是否真的拿到了 uid=0」的判定规则。
 *
 * 为什么单独抽出来：这条规则曾经两次把**成功**判成失败（9.104 与后面那次
 * `child report uid=0` + `kernelsu 442368` 但 `su → uid=?`），也曾经把失败判成
 * 成功（marker 里只写了裸 `kernelsu`，被 `kernelsu →（无）` 命中）。所以它必须
 * 有单测钉住，而不是每次靠装机看日志。
 *
 * 判定顺序：
 *   1. `su -c id` 里出现 `uid=0` —— 最硬的证据；
 *   2. payloadOk 且成功标记含 `child report uid=0`（payload 自报已经
 *      `setresuid(0,0,0)=0` 并读回 `resuid=0/0/0`）—— 此时 `su` 不可用只是
 *      管理器还没给 shell 授权，属于“extract 层已改 cred、su 未授权”；
 *   3. 其余一律不算成功。
 *
 * 注意：本对象只看 extract 层的 cred 证据，不读 `/proc/modules`；最终是否成功
 * 由 `RunModel.settleOnModule` 以实时 ksud/kernelsu 模块是否存在裁决（9.588）。
 */
object Verdict {

    const val MARKER_CHILD_UID0 = "child report uid=0"

    fun suUid0(verifyLines: List<String>): Boolean =
        verifyLines.any { line ->
            line.contains("su →") && line.contains("uid=0")
        }

    /** 给界面用的一句话说明。 */
    /**
     * 9.292: payload 自报 cred 已改（child report uid=0），即使 su 尚未授权也算 extract 层 rooted。
     * 仅凭 payloadOk 不够：裸 "kernelsu" 会误命中 "kernelsu ->(none)"，必须匹配完整 child report 标记。
     * 模块是否加载由 RunModel.settleOnModule 另行判定，不在本函数内。
     */
    fun rooted(verifyLines: List<String>, marker: String?, payloadOk: Boolean): Boolean {
        if (suUid0(verifyLines)) return true
        if (!payloadOk || marker == null) return false
        // 只看 payload 最后是不是 uid=0：模块是否已加载属于管理器层面的事（9.104 的教训）
        return marker.contains(MARKER_CHILD_UID0)
    }

    fun summary(verifyLines: List<String>, marker: String?, payloadOk: Boolean): String = when {
        suUid0(verifyLines) -> "uid=0 confirmed (su available)"
        rooted(verifyLines, marker, payloadOk) -> "uid=0 confirmed (cred changed; authorize su in the manager)"
        else -> "uid=0 not confirmed"
    }
}
