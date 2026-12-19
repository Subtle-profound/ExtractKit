package com.extractkit.app

import android.content.Context
import java.io.File
import java.security.MessageDigest

/**
 * 9.688（用户 m11905「标定解析器也要更新 适配新的4个链路」）：143204 的本机标定档。
 *
 * 与 99491 的 [WacomCalibStore] 同一套按 release 分文件的思路，但有一处**必须更严**：
 * 上游 uar 的 profile.c 用 strcmp 比 uname -r **整串**，差一个字符就自己拒跑，
 * 所以这里不做 RelMatch（版本+g<hash> 近似），只认全串相等 —— 近似匹配等于把别的
 * build 的 sk_buff / cred 偏移塞进这台的写原语。
 *
 * 目录：filesDir/ek143204/p-<sha256(release) 前 16 位>.json；取的时候仍以文件内容里的
 * "release" 为准，防止同名不同内容的文件混进来。
 */
internal object Ek143204Store {

    private const val DIR = "ek143204"
    private const val PREFIX = "p-"
    private const val SUFFIX = ".json"

    private fun dir(ctx: Context): File = File(ctx.applicationContext.filesDir, DIR)

    private fun sha256(b: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(b)
        val sb = StringBuilder(d.size * 2)
        for (x in d) {
            val v = x.toInt() and 0xFF
            if (v < 16) sb.append('0')
            sb.append(Integer.toHexString(v))
        }
        return sb.toString()
    }

    private fun fileFor(ctx: Context, release: String): File =
        File(dir(ctx), PREFIX + sha256(release.toByteArray(Charsets.UTF_8)).take(16) + SUFFIX)

    /** 从 profile 原文里取 release；取不到就当这份文件不存在。 */
    fun releaseIn(bytes: ByteArray): String? {
        val text = String(bytes, Charsets.UTF_8)
        val m = Regex("\"release\"\\s*:\\s*\"([^\"]*)\"").find(text) ?: return null
        return m.groupValues[1]
    }

    fun save(ctx: Context, release: String, json: String): File? {
        if (release.isBlank()) return null
        val bytes = json.toByteArray(Charsets.UTF_8)
        // 存进去的 release 与参数对不上就不写：以后一定取不回来，先在这里暴露。
        if (releaseIn(bytes) != release) return null
        return try {
            dir(ctx).mkdirs()
            val f = fileFor(ctx, release)
            f.writeBytes(bytes)
            f
        } catch (e: Exception) {
            null
        }
    }

    /** 只认全串相等：uar 自己就是 strcmp，近似匹配在这条链上没有意义。 */
    fun bytesFor(ctx: Context, kernel: String): ByteArray? {
        if (kernel.isBlank()) return null
        val exact = fileFor(ctx, kernel)
        if (exact.isFile) {
            val bytes = runCatching { exact.readBytes() }.getOrNull()
            if (bytes != null && releaseIn(bytes) == kernel) return bytes
        }
        val all = dir(ctx).listFiles { f -> f.isFile && f.name.startsWith(PREFIX) && f.name.endsWith(SUFFIX) }
            ?: return null
        for (f in all) {
            val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
            if (releaseIn(bytes) == kernel) return bytes
        }
        return null
    }

    /** 库里所有条目对应的 release（去重，新的在前）。 */
    fun entries(ctx: Context): List<String> {
        val files = dir(ctx).listFiles { f -> f.isFile && f.name.startsWith(PREFIX) && f.name.endsWith(SUFFIX) }
            ?: return emptyList()
        return files.sortedByDescending { it.lastModified() }
            .mapNotNull { f -> runCatching { releaseIn(f.readBytes()) }.getOrNull() }
            .distinct()
    }

    fun count(ctx: Context): Int = entries(ctx).size
}
