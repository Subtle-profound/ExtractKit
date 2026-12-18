package com.extractkit.app

import android.content.Context
import android.os.Build

/**
 * 荣耀 OTA 内核索引：把本机 (内核 release + 机型 + 系统版本) 映射到正确的 versionId。
 * 数据源 = honor-img 仓库 honor_img_index.db，导出为 assets/symlib/linux_kernel_index.tsv（公共内核索引，不是某条链私有），
 * 每行 6 列：kernelRelease \t versionId \t modelCode \t version \t patch \t size。
 * 同一颗内核常被多个机型/版本共用，故用三键打分选最贴切的一条：
 *   机型码相等 +100，SP 号相等 +50，系统版本前三位相等 +30，同分取 versionId 最大（最新）。
 */
internal object OtaKernelIndex {
    data class Entry(
        val kernel: String,
        val versionId: Long,
        val modelCode: String,
        val version: String,
        val patch: String,
        val size: Long,
    ) {
        val sizeGb: String get() = if (size > 0) String.format("%.2f GB", size / 1073741824.0) else "?"
    }

    private var entries: List<Entry> = emptyList()
    /** 当前找包页选中的匹配结果；[DownloadRunner] 下载时读取它，避免下载到别的机型。 */
    var current: Entry? = null

    private val SP_RE = Regex("SP\\d+")
    private val VER_RE = Regex("\\d+\\.\\d+\\.\\d+")

    fun load(ctx: Context) {
        if (entries.isNotEmpty()) return
        val list = ArrayList<Entry>()
        try {
            ctx.assets.open("symlib/linux_kernel_index.tsv").bufferedReader(Charsets.UTF_8).useLines { lines ->
                lines.forEach { line ->
                    val p = line.split('\t')
                    if (p.size >= 6) {
                        val vid = p[1].toLongOrNull() ?: return@forEach
                        val size = p[5].toLongOrNull() ?: 0L
                        list.add(Entry(p[0], vid, p[2], p[3], p[4], size))
                    }
                }
            }
        } catch (_: Exception) {
        }
        entries = list
    }

    private fun spOf(s: String): String = SP_RE.find(s)?.value ?: ""
    private fun verOf(s: String): String = VER_RE.find(s)?.value ?: ""

    /** 按本机内核 + 机型 + 系统版本找最贴切的 OTA；找不到返回 null。 */
    fun match(ctx: Context, kernel: String): Entry? {
        load(ctx)
        if (entries.isEmpty()) return null
        val rel = kernel.trim().removePrefix("Linux version ").substringBefore(' ').trim()
        if (rel.isEmpty()) return null
        val modelCode = (Build.MODEL ?: "").substringBefore("-")
        val display = Build.DISPLAY ?: ""
        val sp = spOf(display)
        val ver = verOf(display)
        var best: Entry? = null
        var bestScore = -1
        for (e in entries) {
            if (e.kernel != rel) continue
            var s = 0
            if (modelCode.isNotEmpty() && e.modelCode == modelCode) s += 100
            if (sp.isNotEmpty() && spOf(e.version) == sp) s += 50
            if (ver.isNotEmpty() && verOf(e.version) == ver) s += 30
            if (s > bestScore || (s == bestScore && best != null && e.versionId > best.versionId)) {
                bestScore = s; best = e
            }
        }
        current = best
        return best
    }
}