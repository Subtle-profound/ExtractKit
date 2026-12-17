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
    private const val ASSET = "stage/ksu_stage.sh"

    /**
     * 把脚本推上去。
     *
     * 热路径（设备上已是最新）只花 **1 次 exec**：同一条命令里建目录、读设备 sha256、
     * 读执行位，三项都对就直接返回。不命中才走完整下发 —— pushVerified 内部已经核过
     * 长度、sha256 与 chmod/test -x（Shell.kt），所以原先事后的 `wc -c` 与 `test -x`
     * 两次额外往返属于纯重复，已删掉（9.272 要防的「设备上留旧脚本」由 sha256 覆盖）。
     */
    suspend fun deploy(ctx: Context): Boolean = withContext(Dispatchers.IO) {
        val bytes = runCatching { ctx.assets.open(ASSET).use { it.readBytes() } }.getOrNull()
            ?: return@withContext false
        val want = Shell.sha256HexOf(bytes)
        val q = StreamLifecycle.quote(SCRIPT)
        val probe = Shell.exec(
            "mkdir -p $DIR 2>/dev/null; " +
                "sha256sum " + q + " 2>/dev/null; " +
                "test -x " + q + " && echo EXOK || echo EXNO",
        ).second
        val got = probe.lineSequence()
            .map { it.trim() }
            .firstOrNull { it.length > 64 && it[64] == ' ' }
            ?.substringBefore(' ')
            .orEmpty()
        val execOk = probe.lineSequence().any { it.trim() == "EXOK" }
        if (execOk && got.equals(want, ignoreCase = true)) {
            Shell.recordPushInfo("stage=current sha256=$want")
            return@withContext true
        }
        // 9.644: 失败时把 rc、错误文本与 lastPushInfo 一并写进日志，
        // 方便审计台直接定位是写入失败还是 chmod/exec 位没生效。
        val push = Shell.pushVerified(SCRIPT, bytes, executable = true)
        if (push.first != 0) {
            android.util.Log.w("ExtractKit", "stage deploy: push failed rc=" + push.first +
                " err=" + push.second + " info=" + Shell.lastPushInfo)
            return@withContext false
        }
        android.util.Log.i("ExtractKit", "stage deploy: pushed " + Shell.lastPushInfo)
        true
    }
}
