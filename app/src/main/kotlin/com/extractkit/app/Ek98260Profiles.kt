package com.extractkit.app

import android.content.Context
import java.io.File

/** Editable EK-98260 profiles. Local calibrated profiles override bundled ones for the exact same release. */
internal object Ek98260Profiles {
    const val ASSET_DIR = "payload/ek98260/profiles"
    private const val LOCAL_DIR = "ek98260"
    private const val MAX_BYTES = 16384
    private val KEYS = Ek98260Calibrator.KEYS
    private val UINT = Regex("(?:0x[0-9a-fA-F]+|[0-9]+)")

    fun assetName(release: String): String = "ek98260-g" + token(release) + ".profile"
    private fun localDir(ctx: Context): File = File(ctx.filesDir, LOCAL_DIR)
    private fun file(ctx: Context, release: String): File = File(localDir(ctx), assetName(release))
    private fun token(release: String): String {
        Regex("-g([0-9a-f]{12})(?:-|$)").find(release)?.groupValues?.get(1)?.let { return it }
        if (release == "6.1.157-android14-11-maybe-dirty") return "3cb4124251e1"
        return sha256(release).take(12)
    }
    private fun sha256(s: String): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    /** Parse a profile into key/value pairs, or null for malformed input, duplicates, or unsafe geometry. */
    fun parse(bytes: ByteArray): Map<String, String>? {
        if (bytes.isEmpty() || bytes.size > MAX_BYTES) return null
        val text = String(bytes, Charsets.UTF_8)
        val out = LinkedHashMap<String, String>()
        for (raw in text.split('\n')) {
            val line = raw.trimEnd('\r')
            if (line.isBlank() || line.startsWith("#")) continue
            val eq = line.indexOf('=')
            if (eq <= 0 || line.indexOf('=', eq + 1) >= 0) return null
            val k = line.substring(0, eq); val v = line.substring(eq + 1)
            if (k in out) return null
            if (k == "release") {
                if (v.isEmpty() || v.length >= 128 || v.any { it.isWhitespace() }) return null
                out[k] = v
            } else {
                if (k !in KEYS || !UINT.matches(v) || v.length > 20) return null
                out[k] = v
            }
        }
        if (out.size != KEYS.size + 1) return null
        val release = out["release"] ?: return null
        if (out.getValue("release") != release) return null
        val vals = KEYS.associateWith { key ->
            val v = out.getValue(key)
            runCatching { if (v.startsWith("0x")) v.substring(2).toULong(16) else v.toULong(10) }.getOrNull() ?: return null
        }
        fun at(k: String) = vals.getValue(k)
        if ((0..8).any { vals.getValue(KEYS[it]) > 0xffffffffffffffffUL }) return null
        if (listOf(0, 3, 4, 5, 6, 7, 8).any { (at(KEYS[it]) shr 48) != 0xffffUL }) return null
        if (at("timer_site_low21") != (at("static_timer_site") and 0x1fffffUL)) return null
        if (at("copy_process_low21") >= 0x200000UL) return null
        val taskBytes = at("task_alloc_bytes"); val taskMax = at("task_alloc_max")
        if (taskBytes < 0x800UL || taskBytes > 0x200000UL || taskMax < taskBytes || taskMax > 0x200000UL) return null
        val offCred = at("off_task_cred")
        if (offCred == 0UL || (offCred and 7UL) != 0UL || offCred > taskBytes - 8UL) return null
        val credReq = at("cred_req"); val credAlloc = at("cred_alloc")
        if (credReq < 0x80UL || credReq > credAlloc || credAlloc > 0x10000UL || (credAlloc and 7UL) != 0UL) return null
        val timerAlloc = at("timer_alloc")
        if (timerAlloc < 0x40UL || timerAlloc > 0x10000UL || (timerAlloc and 7UL) != 0UL) return null
        val uid = at("cred_uid_off"); val sel = at("selinux_cred_off")
        if ((uid != 4UL && uid != 8UL) || uid + 4UL > credReq) return null
        if ((sel != 0UL && sel != 8UL) || sel + 8UL > credReq) return null
        return out
    }

    fun validText(text: String, expectedRelease: String): Boolean {
        val b = text.toByteArray(Charsets.UTF_8)
        return parse(b)?.get("release") == expectedRelease
    }

    /** Pure storage entry points used by both the app and JVM calibration tests. */
    fun loadFrom(localDir: File, bundled: (String) -> ByteArray?, release: String): ByteArray? {
        val name = assetName(release)
        val local = runCatching { File(localDir, name).takeIf { it.isFile && it.length() <= MAX_BYTES }?.readBytes() }.getOrNull()
        if (local != null && parse(local)?.get("release") == release) return local
        val asset = runCatching { bundled(name) }.getOrNull()
        return asset?.takeIf { parse(it)?.get("release") == release }
    }

    fun saveTo(dir: File, release: String, text: String): Boolean {
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_BYTES || !validText(text, release)) return false
        return runCatching {
            if (!dir.isDirectory && !dir.mkdirs()) return false
            val tmp = File(dir, assetName(release) + ".tmp")
            tmp.writeBytes(bytes)
            val dst = File(dir, assetName(release))
            if (!tmp.renameTo(dst)) { tmp.delete(); return false }
            dst.readBytes().contentEquals(bytes) && parse(dst.readBytes())?.get("release") == release
        }.getOrDefault(false)
    }

    /** Resolve the profile for the exact running release: valid local first, then the bundled asset. */
    fun load(ctx: Context, release: String): ByteArray? = loadFrom(localDir(ctx), { name ->
        runCatching { ctx.assets.open(ASSET_DIR + "/" + name).use { it.readBytes() } }.getOrNull()
    }, release)

    /** Only a fully validated profile is published into the app-private directory. */
    fun save(ctx: Context, release: String, text: String): Boolean = saveTo(localDir(ctx), release, text)
}
