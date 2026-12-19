package com.extractkit.app

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * 9.688（用户 m11905）：整包下载的界面状态。
 *
 * 为什么不复用 [UiStore] 的 download 槽：那套状态机由 ui-rust 的 core 持有，JVM 侧的
 * [LocalUiCore] 只是逐键复刻的兜底；加字段 / 加方法会让两份 schema 分叉。整包与 boot.img
 * 又要同时出现在界面上，所以整包自带一份极简状态（running / done / total / status / error），
 * 界面上 boot 胶囊仍读 UiStore，整包胶囊读这里。
 */
internal object FullOtaRunner {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main = android.os.Handler(android.os.Looper.getMainLooper())

    /** 已请求取消：下载线程每读一块检查一次，命中即抛「已取消」。 */
    @Volatile
    private var cancelFlag = false

    var running by mutableStateOf(false)
        private set
    var done by mutableStateOf(0L)
        private set
    var total by mutableStateOf(0L)
        private set
    var speedBps by mutableStateOf(0.0)
        private set
    var status by mutableStateOf("")
        private set
    var error by mutableStateOf<String?>(null)
        private set
    var resultName by mutableStateOf<String?>(null)
        private set

    val complete: Boolean get() = resultName != null
    val percent: Float get() = if (total <= 0L) 0f else (done.toFloat() / total.toFloat() * 100f).coerceIn(0f, 100f)
    val speedText: String get() = when {
        complete -> "已完成"
        error != null -> "已停止"
        speedBps > 0.0 -> "%.1f MB/s".format(speedBps / 1048576.0)
        else -> "连接中…"
    }

    private fun onMain(block: () -> Unit) { main.post(block) }

    private fun reset() {
        running = true
        done = 0L
        total = 0L
        speedBps = 0.0
        status = "连接荣耀 CDN · 读取 filelist"
        error = null
        resultName = null
    }

    fun start(ctx: Context) {
        val app = ctx.applicationContext
        val vid = OtaKernelIndex.current?.versionId
        if (vid == null) {
            error = "未找到匹配的内核包，请更新内核索引"
            return
        }
        if (running) return
        cancelFlag = false
        reset()
        scope.launch {
            HonorOtaDownloader.fetchFull(app, vid, object : HonorOtaDownloader.Callback {
                override fun onPhase(phase: String) { onMain { status = phase } }
                override fun onProgress(doneBytes: Long, totalBytes: Long, speed: Double) {
                    onMain {
                        done = doneBytes
                        total = totalBytes.coerceAtLeast(1L)
                        speedBps = speed
                    }
                }
                override fun onDone(result: HonorOtaDownloader.Result) {
                    onMain {
                        running = false
                        done = result.size
                        total = result.size.coerceAtLeast(1L)
                        speedBps = 0.0
                        status = "Download/ExtractKit"
                        resultName = result.displayName
                    }
                }
                override fun onError(message: String) {
                    onMain {
                        running = false
                        speedBps = 0.0
                        error = message
                    }
                }
            }, isCancelled = { cancelFlag })
        }
    }

    /** 保留上次的结果时不再重复下载；失败/取消后重试由按钮重新调用 [start]。 */
    fun dismissResult() { resultName = null; error = null; status = ""; done = 0L; total = 0L }

    fun cancel() { if (running) { cancelFlag = true; status = "取消中…" } }
}
