package com.extractkit.app

import android.content.Context
import java.io.File
import java.security.MessageDigest

/**
 * 9.486：53361 的 bindko 要的是「这台内核」的连接期符号地址表。
 *
 * 为什么不预置 15 份：上游 cve53361 的 syms_kernel.txt 是每台设备一份的私有资产
 * （从该机 vmlinux/Image 的 kallsyms 扒），RELEASE.md 明说不随仓库分发；我们手上
 * 只有本机 6.6.118-g554929766a0d 那一份。所以改成标定时顺带生成 —— 用户导入本机
 * boot.img/Image 后，同一份 kallsyms 顺便落一张全表，bindko 只取它要的那 259 个。
 *
 * 格式与 ek53361-*.ksyms 一致（bindko 的 read_syms 认 NAME 0xADDR），额外带 # 头：
 *   # kernel_release: <uname -r 全串>   ← 取表时按 RelMatch.same 校验，绝不跨 build 用
 *   # symbol_count: N
 * 丢掉 __ksymtab_ / __kstrtab 这类纯元数据（本机 111075 名里 9100 个），省 ~0.4 MB。
 */
internal object EkSymsStore {

    private const val DIR = "ek-syms"
    private val SKIP = arrayOf("__crc_", "__ksymtab", "__kstrtab", "__kstrtabns", "__bpf_ksym")

    /** 纯函数，单测直接打它。按地址升序。 */
    fun build(names: Map<String, Long>, release: String, dynCred: Long? = null, dynSkb: Long? = null): String {
        val rows = ArrayList<Map.Entry<String, Long>>(names.size)
        for (e in names) {
            val n = e.key
            if (n.isEmpty() || n[0] == '.') continue
            var skip = false
            for (p in SKIP) if (n.startsWith(p)) { skip = true; break }
            if (!skip) rows.add(e)
        }
        rows.sortWith(compareBy({ it.value }, { it.key }))
        val sb = StringBuilder(rows.size * 40 + 128)
        sb.append("# format: 1\n")
        sb.append("# kernel_release: ").append(release).append('\n')
        sb.append("# symbol_count: ").append(rows.size).append('\n')
        sb.append("# note: link-time VAs; bindko adds the boot slide\n")
        if (dynCred != null) sb.append("# dyn_cred_alloc_link=0x").append(java.lang.Long.toHexString(dynCred)).append('\n')
        if (dynSkb != null) sb.append("# dyn_skbdata_link=0x").append(java.lang.Long.toHexString(dynSkb)).append('\n')
        for (e in rows) {
            sb.append(e.key).append(' ').append("0x").append(java.lang.Long.toHexString(e.value)).append('\n')
        }
        return sb.toString()
    }

    private fun sha16(s: String): String {
        val d = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(16)
        for (i in 0 until 8) {
            val v = d[i].toInt() and 0xFF
            if (v < 16) sb.append('0')
            sb.append(Integer.toHexString(v))
        }
        return sb.toString()
    }

    private fun dir(ctx: Context): File = File(ctx.applicationContext.filesDir, DIR)

    private fun fileFor(ctx: Context, release: String): File = File(dir(ctx), "k-" + sha16(release) + ".txt")

    /**
     * 存一份；release 为空或符号表为空就什么都不做。
     * 这是 4 MB 级写盘，调用方必须放在 IO 线程。
     */
    fun save(ctx: Context, release: String, names: Map<String, Long>, dynCred: Long? = null, dynSkb: Long? = null, ambiguous: Set<String>? = null, structure: Map<String, String>? = null): File? {
        if (release.isBlank() || names.isEmpty()) return null
        return try {
            dir(ctx).mkdirs()
            val f = fileFor(ctx, release)
            val bytes = build(names, release, dynCred, dynSkb).toByteArray(Charsets.UTF_8)
            f.writeBytes(bytes)
            val meta = File(f.path + ".meta")
            if (ambiguous != null) {
                // Evidence for raw: a missing/old sidecar is deliberately not equivalent to "no collisions".
                val lines = mutableListOf("format=1", "release=$release", "sha256=" + hex(bytes))
                ambiguous.asSequence().filter { it.isNotBlank() }.sorted().forEach { lines += "ambiguous=$it" }
                meta.writeText(lines.joinToString("\n", postfix = "\n"), Charsets.UTF_8)
            } else if (meta.exists()) meta.delete()
            // 99235 的结构偏移与 kallsyms 同一次标定产出，独立 sidecar 保存，不碰 raw 的证据校验。
            val sf = File(f.path + ".struct")
            val stext = buildStructureText(release, structure)
            if (stext == null) {
                // 新一次标定没有完整布局时，旧 sidecar 不能继续冒充本次证据。
                if (sf.exists()) sf.delete()
            } else {
                sf.writeText(stext, Charsets.UTF_8)
            }
            f
        } catch (e: Exception) {
            null
        }
    }

    data class Evidence(val bytes: ByteArray, val release: String, val ambiguous: Set<String>)

    private val STRUCT_KEY = Regex("[a-z_]+")
    private val STRUCT_VALUE = Regex("^0x[0-9a-f]+$")

    /** 纯函数：写出 99235 的 BTF 结构 sidecar；空布局、非法键值一律拒绝。 */
    fun buildStructureText(release: String, structure: Map<String, String>?): String? {
        if (release.isBlank() || structure.isNullOrEmpty()) return null
        val lines = mutableListOf("format=1", "release=$release")
        for ((k, v) in structure.toSortedMap()) {
            if (!k.matches(STRUCT_KEY) || !v.matches(STRUCT_VALUE)) return null
            lines += "$k=$v"
        }
        return lines.joinToString("\n", postfix = "\n")
    }

    /** 纯函数：严格校 release、格式、键值；重复键或空表返回 null。 */
    fun parseStructureText(release: String, text: String?): Map<String, String>? {
        if (release.isBlank() || text.isNullOrEmpty()) return null
        val lines = text.split('\n').let { if (it.last().isEmpty()) it.dropLast(1) else it }
        if (lines.size < 3 || lines[0] != "format=1" || lines[1] != "release=$release") return null
        val out = LinkedHashMap<String, String>()
        for (line in lines.drop(2)) {
            val eq = line.indexOf('=')
            if (eq <= 0) return null
            val k = line.substring(0, eq)
            val v = line.substring(eq + 1)
            if (!k.matches(STRUCT_KEY) || !v.matches(STRUCT_VALUE) || out.put(k, v) != null) return null
        }
        return out.ifEmpty { null }
    }

    private fun hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /** Raw accepts only a calibration whose sidecar matches this exact file and release. */
    fun evidenceFor(ctx: Context, kernel: String): Evidence? {
        if (kernel.isBlank()) return null
        val candidates = ArrayList<File>()
        val exact = fileFor(ctx, kernel)
        if (exact.isFile) candidates += exact
        dir(ctx).listFiles { f -> f.isFile && f.name.startsWith("k-") && f.name.endsWith(".txt") }?.let { all ->
            for (f in all) if (f.path != exact.path) candidates += f
        }
        for (f in candidates) {
            val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
            val rel = releaseIn(bytes) ?: continue
            if (!RelMatch.same(rel, kernel)) continue
            val meta = runCatching { File(f.path + ".meta").readLines(Charsets.UTF_8) }.getOrNull() ?: continue
            if (meta.firstOrNull() != "format=1") continue
            val digest = meta.firstOrNull { it.startsWith("sha256=") }?.removePrefix("sha256=")
            val mrel = meta.firstOrNull { it.startsWith("release=") }?.removePrefix("release=")
            if (digest != hex(bytes) || mrel != rel) continue
            val amb = meta.filter { it.startsWith("ambiguous=") }.map { it.removePrefix("ambiguous=") }.toSet()
            return Evidence(bytes, rel, amb)
        }
        return null
    }

    fun releaseIn(bytes: ByteArray): String? {
        val text = String(bytes, Charsets.UTF_8)
        val m = Regex("^#\\s*kernel_release:\\s*(\\S+)\\s*$", RegexOption.MULTILINE).find(text) ?: return null
        return m.groupValues[1]
    }

    /** 同 build 才给（全串优先，其次 RelMatch）。 */
    fun textFor(ctx: Context, kernel: String): ByteArray? {
        if (kernel.isBlank()) return null
        val exact = fileFor(ctx, kernel)
        if (exact.isFile) {
            val bytes = runCatching { exact.readBytes() }.getOrNull()
            val rel = bytes?.let { releaseIn(it) }
            if (bytes != null && rel != null && RelMatch.same(rel, kernel)) return bytes
        }
        val all = dir(ctx).listFiles { f -> f.isFile && f.name.startsWith("k-") && f.name.endsWith(".txt") }
            ?: return null
        for (f in all) {
            val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
            val rel = releaseIn(bytes) ?: continue
            if (RelMatch.same(rel, kernel)) return bytes
        }
        return null
    }

    /** 98937 的地址与结构偏移只认 release 全串一致的标定，不跨本地构建戳借用。 */
    fun textForExact(ctx: Context, kernel: String): ByteArray? {
        if (kernel.isBlank()) return null
        val exact = fileFor(ctx, kernel)
        if (exact.isFile) {
            val bytes = runCatching { exact.readBytes() }.getOrNull()
            if (bytes != null && releaseIn(bytes) == kernel) return bytes
        }
        val all = dir(ctx).listFiles { f -> f.isFile && f.name.startsWith("k-") && f.name.endsWith(".txt") } ?: return null
        for (f in all) {
            val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
            if (releaseIn(bytes) == kernel) return bytes
        }
        return null
    }

    fun count(ctx: Context): Int = dir(ctx).listFiles { f -> f.isFile && f.name.endsWith(".txt") }?.size ?: 0

    /** 读出与这台内核 release 严格一致的标定 BTF 布局；缺 sidecar 或格式不全返回 null。 */
    fun structureFor(ctx: Context, kernel: String): Map<String, String>? {
        if (kernel.isBlank()) return null
        val exact = fileFor(ctx, kernel)
        val candidates = ArrayList<File>()
        if (exact.isFile) candidates += exact
        dir(ctx).listFiles { f -> f.isFile && f.name.startsWith("k-") && f.name.endsWith(".txt") }?.let { all ->
            for (f in all) if (f.path != exact.path) candidates += f
        }
        for (f in candidates) {
            val bytes = runCatching { f.readBytes() }.getOrNull() ?: continue
            if (releaseIn(bytes) != kernel) continue
            val text = runCatching { File(f.path + ".struct").readText(Charsets.UTF_8) }.getOrNull() ?: continue
            parseStructureText(kernel, text)?.let { return it }
        }
        return null
    }
}
