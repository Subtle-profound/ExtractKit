package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 管理器自检：对**每一个**已安装的管理器，跑一遍 ksu_stage.sh 的解析分支
 * （EXTRACTKIT_DRYRUN=1，只解析、不覆盖任何文件），把「会用哪个 ksud、
 * 是不是借用别家的」摊开给用户看。
 *
 * 为什么要这个：包名送错/ksud 借错品牌都会表现成「提权成功但管理器没越狱」，
 * 而那种现象很难从日志里一眼看出根因。自检表把判定提前暴露。
 */
object ManagerAudit {

    data class Row(
        val pkg: String,
        val label: String,
        val src: String,
        val owner: String,
        val cross: Boolean,
        val why: String,
    ) {
        /** shell 域读不了 /data/app，这一项没法判断（不是"缺 ksud"） */
        val noPerm: Boolean get() = why == "noperm"

        /** 一行结论：自我 / 借用 / 缺失 / 无权限 */
        val verdict: String
            get() = when {
                noPerm -> "需 root 才能读"
                src.isBlank() -> "缺 ksud"
                !cross -> "自我"
                owner.isBlank() -> "借用（未知来源）"
                else -> "借用 $owner"
            }

        val isSelf: Boolean get() = !noPerm && src.isNotBlank() && !cross
    }

    const val DIR = "/data/local/tmp/extract-kit"

    /** 下发后的脚本路径；9.199 起主链把它作为 EXTRACTKIT_STAGE 传给 payload。 */
    const val SCRIPT = "$DIR/ksu_stage.sh"
    const val FINALIZE_SCRIPT = "$DIR/ek_finalize.sh"
    private const val ASSET = "stage/ksu_stage.sh"
    private const val FINALIZE_ASSET = "stage/ek_finalize.sh"

    /**
     * 把脚本推上去。
     *
     * 9.673（用户第 2 条）：不再先比设备上的 sha256 决定是否跳过，也不再推完复核 ——
     * 一律 rm -f 后直写同一路径（覆盖旧脚本就靠这一下），推完立刻用。
     * 写入失败时把 rc、错误文本与 lastPushInfo 一并写进 logcat，便于审计台定位。
     */
    suspend fun deploy(ctx: Context): Boolean = withContext(Dispatchers.IO) {
        val stageBytes = runCatching { ctx.assets.open(ASSET).use { it.readBytes() } }.getOrNull()
            ?: return@withContext false
        val finBytes = runCatching { ctx.assets.open(FINALIZE_ASSET).use { it.readBytes() } }.getOrNull()
            ?: return@withContext false
        Shell.exec("mkdir -p $DIR 2>/dev/null; rm -f " + StreamLifecycle.quote(SCRIPT) + " " + StreamLifecycle.quote(FINALIZE_SCRIPT) + " 2>/dev/null")
        val push = Shell.pushFile(SCRIPT, stageBytes, executable = true)
        if (push.first == 0) {
            val pf = Shell.pushFile(FINALIZE_SCRIPT, finBytes, executable = true)
            if (pf.first != 0) return@withContext false
        }
        if (push.first != 0) {
            android.util.Log.w(
                "ExtractKit",
                "stage deploy: push failed rc=" + push.first +
                    " err=" + push.second + " info=" + Shell.lastPushInfo,
            )
            return@withContext false
        }
        android.util.Log.i("ExtractKit", "stage deploy: pushed " + Shell.lastPushInfo)
        true
    }
}
