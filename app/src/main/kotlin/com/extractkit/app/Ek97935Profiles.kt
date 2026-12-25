package com.extractkit.app

import android.content.Context
import java.io.File
import java.security.MessageDigest

/** Editable 97935 profiles. A calibrated exact-release profile overrides the bundled one. */
internal object Ek97935Profiles {
    const val ASSET_DIR = "payload/ek97935/profiles"
    private const val LOCAL_DIR = "ek97935"
    private const val MAX_BYTES = 32768
    private val KEY = Regex("[a-z][a-z0-9_.]{1,79}")
    private val NUMERIC = Regex("(?:0x[0-9a-fA-F]+|[0-9]+)")
    // The engine identifies the build by profile.kernel_release (there is no separate release key).
    private val REQUIRED = setOf("profile.name","profile.kernel_release","profile.build","symbol.hid_alloc_site","symbol.named_triggers","symbol.selinux_state","symbol.module_notify_list","symbol.hist_field_const","leak.uhid_device_req","leak.hid_device_req","leak.cred_site_low21","leak.cred_req_min","leak.cred_req_max","layout.h.size","layout.hf.size","layout.hf.offset","layout.hf.is_signed","layout.hf.var_name","layout.hf.constant","value.hf.fn_const","value.hf.fn_is_pointer","layout.cred.uid","layout.cred.suid","layout.cred.euid","layout.cred.fsuid","layout.cred.securebits","layout.cred.cap_prm","layout.cred.cap_eff","layout.cred.cap_bset")
    // Symbolic values consumed by the engine as strings (paths, trace/trigger syntax, UHID and netlink names).
    // Every other key is a number; a malformed token is rejected before the profile reaches the engine.
    private val TEXT_KEYS = setOf("profile.name","profile.kernel_release","profile.build","process.writer_name","path.trace_root","path.uhid","path.selinux_enforce","path.self_status","path.hooks_defend_data","symbol.capable","symbol.module_sect_read","status.cap_eff_field","status.cap_bnd_field","trace.event_path","trace.kmem_events","trigger.attrs_name","trigger.key_field","trigger.value_field","trigger.clock","trigger.b_filter_fmt","fake.field_name","fake.field_type","uhid.name","uhid.phys","uhid.report_desc","mcast.ifname","mcast.group")
    fun token(release: String): String {
        Regex("-g([0-9a-f]{12})(?:-|$)").find(release)?.groupValues?.get(1)?.let { return it }
        if (release == "6.1.157-android14-11-maybe-dirty") return "3cb4124251e1"
        return MessageDigest.getInstance("SHA-256").digest(release.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }.take(12)
    }
    fun assetName(release: String): String = "ek97935-g" + token(release) + ".profile"
    private fun dir(ctx: Context): File = File(ctx.filesDir, LOCAL_DIR)
    fun parse(bytes: ByteArray): Map<String,String>? {
        if (bytes.isEmpty() || bytes.size > MAX_BYTES) return null
        val out = LinkedHashMap<String,String>()
        val text = String(bytes, Charsets.UTF_8)
        if (!text.toByteArray(Charsets.UTF_8).contentEquals(bytes)) return null
        val lines = text.split('\n')
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            if (line.length > 4096) return null
            val eq = line.indexOf('='); if (eq <= 0) return null
            val k = line.substring(0,eq).trim(); val v = line.substring(eq+1).trim()
            if (!KEY.matches(k) || k in out || v.isEmpty() || v.length > 1024 || v.any { it.code < 0x20 || it.code > 0x7e }) return null
            if (k !in TEXT_KEYS && !NUMERIC.matches(v)) return null
            out[k] = v
        }
        return out.takeIf { it.keys.containsAll(REQUIRED) && NUMERIC.matches(it.getValue("leak.cred_site_low21")) }
    }
    fun validText(text: String, release: String): Boolean { val m=parse(text.toByteArray(Charsets.UTF_8)) ?: return false; return m["profile.kernel_release"] == release && m["profile.name"] == "ek97935_" + token(release) }
    fun loadFrom(localDir: File, bundled: (String)->ByteArray?, release: String): ByteArray? {
        val name = assetName(release)
        val local = runCatching { File(localDir,name).takeIf { it.isFile && it.length() <= MAX_BYTES }?.readBytes() }.getOrNull()
        if (local != null && validText(String(local, Charsets.UTF_8), release)) return local
        val asset = runCatching { bundled(name) }.getOrNull() ?: return null
        return asset.takeIf { validText(String(it, Charsets.UTF_8), release) }
    }
    fun load(ctx: Context, release: String): ByteArray? = loadFrom(dir(ctx), { name -> runCatching { ctx.assets.open(ASSET_DIR+"/"+name).use { it.readBytes() } }.getOrNull() }, release)
    fun saveTo(dir: File, release: String, text: String): Boolean {
        val bytes=text.toByteArray(Charsets.UTF_8); if(bytes.size > MAX_BYTES || !validText(text, release)) return false
        return runCatching { if(!dir.isDirectory && !dir.mkdirs()) return false; val tmp=File(dir,assetName(release)+".tmp"); tmp.writeBytes(bytes); val dst=File(dir,assetName(release)); if(!tmp.renameTo(dst)){ tmp.delete(); return false }; dst.readBytes().contentEquals(bytes) && validText(String(dst.readBytes(),Charsets.UTF_8),release) }.getOrDefault(false)
    }
    fun save(ctx: Context, release: String, text: String): Boolean = saveTo(dir(ctx),release,text)
}
