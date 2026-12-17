package com.extractkit.app

/**
 * 链结果行的分层解析（9.586 抽出，9.588 注释更新；纯函数便于单测）。
 *
 * 9.588 起，RunModel 的成功判定统一按 /proc/modules 看 ksud/kernelsu 模块在不在，
 * 不再依赖这里的 mgr 注册回读。本对象只保留作日志/单测的分层描述：
 *  - root：本轮是否拿到 uid=0；
 *  - mgr ：历史注册层（mgr=registered / 内核参数读回），仅供日志参考，不参与成功判定；
 *  - why ：失败原因，供日志直接显示。
 * 注意：mgr=unverified 只表示“注册未回读”，在 9.588 的新判据下不再让成功变“未成功”。
 */
object ChainVerdict {

    data class Layers(val ok: Boolean, val root: Boolean, val mgr: Boolean, val mgrState: String, val why: String)

    /** 解析 "OK via=… root=1 mgr=unverified" / "FAIL why=root_stage rc=1 ready=0" 这类单行结果。 */
    fun parse(result: String): Layers {
        val head = result.trim().substringBefore(' ')
        val ok = head == "OK"
        val fields = result.trim().split(' ').drop(1)
            .mapNotNull { f -> val i = f.indexOf('='); if (i <= 0) null else f.substring(0, i) to f.substring(i + 1) }
            .toMap()
        val rootField = fields["root"]
        val root = when {
            rootField == "1" -> true
            rootField == "0" -> false
            else -> ok && (fields["via"]?.contains("already_root") == true || fields["what"]?.contains("root_caps") == true)
        }
        val mgrField = fields["mgr"] ?: fields["mgr_ready"]
        val mgrState = when (mgrField) {
            null -> "unverified"
            "registered" -> "registered"
            "1" -> "registered"
            else -> mgrField
        }
        val why = fields["why"] ?: if (ok) "" else head
        return Layers(ok, ok && root, ok && mgrState == "registered", mgrState, why)
    }

    /** 只用于日志/界面的一句话。 */
    fun describe(l: Layers): String =
        when {
            !l.ok -> "失败(" + l.why + ")"
            !l.root -> "已就绪但未拿到 uid0"
            l.mgr -> "uid0 + 管理器已注册"
            else -> "uid0 已拿到；管理器注册 " + l.mgrState
        }
}
