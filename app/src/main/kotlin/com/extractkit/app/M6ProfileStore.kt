package com.extractkit.app

import android.content.Context
import java.io.File
import java.security.MessageDigest

/**
 * M6 两链的本机标定档存储（仿 [Ek143204Store]，按 release 全串分文件）。
 * 98260 是 JSON（"release": "..."），99490 是 key=value（release=...），
 * releaseIn 同时兼容两种，取文件内容里的 release 为准，绝不近似匹配。
 */
internal object M6ProfileStore {

    private const val DIR = "m6"
    private const val PREFIX = "p-"
    private const val SUFFIX = ".profile"
    private val JSON_RELEASE = Regex("\"release\"\\s*:\\s*\"([^\"]*)\"")
    private val KV_RELEASE = Regex("(?m)^release=(\\S+)")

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

    private fun fileFor(ctx: Context, kind: ChainKind, release: String): File {
        val token = when (kind) { ChainKind.EK98260 -> "98260" else -> "99490" }
        val key = "$token|$release"
        return File(dir(ctx), PREFIX + token + "-" + sha256(key.toByteArray(Charsets.UTF_8)).take(16) + SUFFIX)
    }

    /** 从 profile 原文取 release；JSON 与 key=value 两种格式都认。 */
    fun releaseIn(bytes: ByteArray): String? {
        val text = String(bytes, Charsets.UTF_8)
        return JSON_RELEASE.find(text)?.groupValues?.get(1)
            ?: KV_RELEASE.find(text)?.groupValues?.get(1)
    }

    fun save(ctx: Context, kind: ChainKind, release: String, text: String): File? {
        if (release.isBlank()) return null
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (releaseIn(bytes) != release) return null
        return try {
            dir(ctx).mkdirs()
            val f = fileFor(ctx, kind, release)
            f.writeBytes(bytes)
            f
        } catch (e: Exception) {
            null
        }
    }

    /** 只认全串相等，和随包 uar 的 strcmp 一致。 */
    fun bytesFor(ctx: Context, kind: ChainKind, release: String): ByteArray? {
        if (release.isBlank()) return null
        val exact = fileFor(ctx, kind, release)
        if (exact.isFile) {
            val bytes = runCatching { exact.readBytes() }.getOrNull()
            if (bytes != null && releaseIn(bytes) == release) return bytes
        }
        val token = if (kind == ChainKind.EK98260) "98260" else "99490"
        val all = dir(ctx).listFiles { f -> f.isFile && f.name.startsWith(PREFIX + token + "-") && f.name.endsWith(SUFFIX) }
            ?: return null
        for (f in all) {
            val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
            if (releaseIn(bytes) == release) return bytes
        }
        return null
    }

    fun has(ctx: Context, kind: ChainKind, release: String): Boolean = bytesFor(ctx, kind, release) != null
}