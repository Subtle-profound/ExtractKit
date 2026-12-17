package com.extractkit.app

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream

/**
 * 9.411: 标定入口自带解压。
 *
 * 刷机站 / 网盘给的 "boot.img" 常常是整文件压缩过的（zstd 最常见），以前只能让用户去电脑上
 * 解一层再导回来。这里直接在 App 里把整文件容器剥掉，落一份 raw 镜像到 cache，再按原来的
 * boot 头解析。只处理「整个文件就是一个流」的容器；zip / payload.bin 要挑分区，仍交给电脑。
 */
object ImageUnpack {

    /** 单个镜像上限：真机 boot.img 一般 < 100 MB，留足余量又不至于把手机写满。 */
    private const val MAX_UNPACK = 512L * 1024 * 1024

    fun canUnpack(container: String): Boolean =
        container == "zstd" || container == "gzip" || container == "lz4" || container == "sparse" ||
            container == "zip"

    fun outputFile(context: Context): File = File(context.cacheDir, "boot-unpacked.img")

    /**
     * 把 uri 解成 raw 镜像写到 cache，返回文件；失败返回 null。
     * zstd / gzip 走流式（边解边写，不吃内存），lz4 / sparse 在内存里解（这两种体积本来就不大）。
     */
    fun unpack(
        context: Context,
        resolver: ContentResolver,
        uri: Uri,
        container: String,
        log: (String) -> Unit,
    ): File? {
        val out = outputFile(context)
        out.delete()
        return try {
            when (container) {
                "zstd" -> unpackZstd(context, resolver, uri, out, log)
                "gzip" -> {
                    val g = pump(resolver, uri, out, container, log) { i -> GZIPInputStream(i, 1 shl 16) }
                    if (g != null && bootComplete(g)) g else {
                        out.delete()
                        log("! gzip 解出的内容不是完整 boot 镜像")
                        null
                    }
                }
                "lz4" -> {
                    val all = readCapped(resolver, uri)
                    if (all == null || all.isEmpty()) {
                        out.delete()
                        null
                    } else {
                        val raw = if ((all[0].toInt() and 0xFF) == 0x04) Lz4.frame(all) else Lz4.legacy(all)
                        if (raw == null || raw.size < 4096) {
                            out.delete()
                            null
                        } else {
                            out.writeBytes(raw)
                            if (bootComplete(out)) {
                                log("解压出 " + (raw.size / 1024 / 1024) + " MiB (lz4)")
                                out
                            } else {
                                out.delete()
                                log("! lz4 解出的内容不是完整 boot 镜像")
                                null
                            }
                        }
                    }
                }
                "sparse" -> {
                    val all = readCapped(resolver, uri)
                    if (all == null) {
                        out.delete()
                        null
                    } else {
                        val raw = Sparse.expand(all)
                        if (raw == null || raw.size < 4096) {
                            out.delete()
                            null
                        } else {
                            out.writeBytes(raw)
                            if (bootComplete(out)) {
                                log("sparse 展开成 " + (raw.size / 1024 / 1024) + " MiB")
                                out
                            } else {
                                out.delete()
                                log("! sparse 展开的内容不是完整 boot 镜像")
                                null
                            }
                        }
                    }
                }
                "zip" -> unpackZip(context, resolver, uri, out, log)
                else -> null
            }
        } catch (t: Throwable) {
            // Unsafe / 类加载 / 解压器内部错误都兜在这里：退回「请在电脑上解一层」的提示
            log("! 解压失败：" + t.javaClass.simpleName + ": " + t.message)
            out.delete()
            null
        }
    }


    /**
     * 9.496: 刷机站 / 网盘给的「boot.img」经常其实是个 zip（里面装着 boot.img、init_boot.img，
     * 或者整个 OTA）。这里只挑最像 boot.img 的一个条目解到 cache，不整包解压、不把大块读进内存。
     */
    private fun unpackZip(
        context: Context,
        resolver: ContentResolver,
        uri: Uri,
        out: File,
        log: (String) -> Unit,
    ): File? {
        resolver.openInputStream(uri)?.use { rawIn ->
            var targetName: String? = null
            ZipInputStream(BufferedInputStream(rawIn, 1 shl 16)).use { zin ->
                var exact: ZipEntry? = null
                var fallback: ZipEntry? = null
                while (true) {
                    val e = zin.nextEntry ?: break
                    if (e.isDirectory) continue
                    val name = e.name.substringAfterLast('/').lowercase()
                    if (name == "boot.img") { exact = e; break }
                    if (name == "init_boot.img" || name == "vendor_boot.img") continue
                    if (name.endsWith(".img") && fallback == null) fallback = e
                }
                val pick = exact ?: fallback
                if (pick == null) {
                    log("! zip 里没有 .img 条目（可能只有 payload.bin 的整包 OTA），请用 payload-dumper-go 抽 boot.img")
                    return null
                }
                targetName = pick.name
            }
            if (targetName == null) return@use null
            // 重新开流按名字定位：fallback 命中后上一轮循环不会 break，
            // 如果沿用同一 zin 会从 fallback 条目之后开始读。
            val raw2 = resolver.openInputStream(uri) ?: return@use null
            ZipInputStream(BufferedInputStream(raw2, 1 shl 16)).use { zin2 ->
                var e2: ZipEntry? = null
                while (true) {
                    val e = zin2.nextEntry ?: break
                    if (e.name == targetName) { e2 = e; break }
                }
                if (e2 == null) {
                    log("! 二次定位 zip 条目失败：" + targetName)
                    return null
                }
                log("zip 里挑中 " + targetName + "（" + e2.size / 1024 / 1024 + " MiB）")
                var total = 0L
                out.outputStream().use { os ->
                    val buf = ByteArray(1 shl 16)
                    while (true) {
                        val n = zin2.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > MAX_UNPACK) {
                            out.delete()
                            log("! 条目超过 " + (MAX_UNPACK / 1024 / 1024) + " MiB，放弃")
                            return null
                        }
                        os.write(buf, 0, n)
                    }
                }
                if (!bootComplete(out)) {
                    out.delete()
                    log("! zip 里的内容不是完整 boot 镜像")
                    return null
                }
                log("解出 " + (out.length() / 1024 / 1024) + " MiB (zip)")
                return out
            }
        }
        return null
    }

    /**
     * 9.490: 整文件 zstd 有两种装法 ——
     *  (a) 整个文件是一个流（最常见）；
     *  (b) 原始镜像按 32 MiB 切块，每块单独压一帧，帧写在各自块首、块内剩余留零。
     * 先按 (a) 解一趟，产物的 boot 头能对上（kernel_size 装得进文件）就用；否则按 (b) 再解一趟。
     * 只按「有没有 ANDROID! 头」判断会被 (b) 的第一帧骗过：(b) 解出来只有 32 MiB，头里的
     * kernel_size 却有 40 MB，切 kernel 时才会炸，所以这里必须校验长度。
     */
    private fun unpackZstd(
        context: Context,
        resolver: ContentResolver,
        uri: Uri,
        out: File,
        log: (String) -> Unit,
    ): File? {
        val a = File(context.cacheDir, "boot-unpacked.single.img").apply { delete() }
        // 32 MiB 分块的多帧文件让单流解码读到帧间零填充时抛 IOException；
        // 这里必须吞掉并按“单流失败”处理，否则异常越过 unpack() 直接 null，chunked 分支永远轮不到。
        val one = runCatching {
            pump(resolver, uri, a, "zstd", log) { i ->
                io.airlift.compress.zstd.ZstdInputStream(BufferedInputStream(i, 1 shl 16))
            }
        }.getOrNull()
        if (one != null && bootComplete(one)) {
            if (!one.renameTo(out)) {
                one.copyTo(out, true)
                one.delete()
            }
            return out
        }
        val partial = if (one != null) one.length() else 0L
        a.delete()
        log("单流只解出 " + (partial / 1024 / 1024) + " MiB，改按 32 MiB 分块再解一趟")
        val b = File(context.cacheDir, "boot-unpacked.chunked.img").apply { delete() }
        val total = try {
            resolver.openInputStream(uri)!!.use { raw ->
                b.outputStream().use { o ->
                    ZstdChunks.decode(BufferedInputStream(raw, 1 shl 16), o, ZstdChunks.BLOCK, log)
                }
            }
        } catch (t: Throwable) {
            log("! 分块解压失败：" + t.javaClass.simpleName + ": " + t.message)
            0L
        }
        if (total >= 4096 && bootComplete(b)) {
            if (!b.renameTo(out)) {
                b.copyTo(out, true)
                b.delete()
            }
            return out
        }
        b.delete()
        log("! zstd 的两种装法都没解出可用镜像；请在电脑上解一层：zstd -d 原文件 -o boot.img")
        return null
    }

    /** 解出来的东西是不是一个「完整的」boot 镜像：头能认出来，且 kernel 段装得进文件。 */
    private fun bootComplete(f: File): Boolean {
        if (!f.isFile || f.length() < 4096) return false
        val head = ByteArray(4096)
        val n = f.inputStream().use { it.read(head) }
        if (n < 1024) return false
        val info = try {
            BootImage.parseHeader(head, f.length())
        } catch (_: Throwable) {
            null
        }
        if (info != null) {
            return info.kernelOffset.toLong() + info.kernelSize.toLong() <= f.length()
        }
        // 裸 Image：ARM64 魔数在 0x38
        return n >= 0x3C && head[0x38] == 0x41.toByte() && head[0x39] == 0x52.toByte() &&
            head[0x3A] == 0x4D.toByte() && head[0x3B] == 0x64.toByte()
    }

    /** 读入内存的输入统一设 512 MiB 上限，防止伪造 boot.img 撑爆堆。 */
    private fun readCapped(resolver: ContentResolver, uri: Uri): ByteArray? {
        val input = resolver.openInputStream(uri) ?: return null
        return input.use { ins ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = ins.read(buf)
                if (n < 0) break
                if (out.size().toLong() + n > MAX_UNPACK) return null
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
    }

    private inline fun pump(
        resolver: ContentResolver,
        uri: Uri,
        out: File,
        container: String,
        log: (String) -> Unit,
        wrap: (InputStream) -> InputStream,
    ): File? {
        var total = 0L
        var overflow = false
        resolver.openInputStream(uri)!!.use { raw ->
            val input = wrap(raw)
            out.outputStream().use { o ->
                val buf = ByteArray(1 shl 20)
                while (true) {
                    val n = input.read(buf, 0, buf.size)
                    if (n < 0) break
                    o.write(buf, 0, n)
                    total += n
                    if (total > MAX_UNPACK) {
                        overflow = true
                        break
                    }
                }
            }
        }
        if (overflow) {
            out.delete()
            log("! 解压结果超过 " + (MAX_UNPACK / 1024 / 1024) + " MiB，放弃")
            return null
        }
        log("解压出 " + (total / 1024 / 1024) + " MiB (" + container + ")")
        return if (total >= 4096) out else {
            out.delete()
            null
        }
    }
}

/**
 * Android sparse 镜像 -> raw（simg2img 的最小实现）。
 * 只读 chunk：RAW / FILL / DONT_CARE / CRC32，覆盖 fastboot 与厂商工具产出的镜像足够。
 */
object Sparse {

    fun expand(src: ByteArray): ByteArray? {
        if (src.size < 28) return null
        fun u32(at: Int) = (src[at].toInt() and 0xFF) or
            ((src[at + 1].toInt() and 0xFF) shl 8) or
            ((src[at + 2].toInt() and 0xFF) shl 16) or
            ((src[at + 3].toInt() and 0xFF) shl 24)
        fun u16(at: Int) = (src[at].toInt() and 0xFF) or ((src[at + 1].toInt() and 0xFF) shl 8)
        // sparse_header: magic@0, major@4(u16), minor@6(u16), file_hdr_sz@8(u16),
        // chunk_hdr_sz@10(u16), blk_sz@12(u32), total_blks@16(u32), total_chunks@20, checksum@24
        if (u32(0) != 0xED26FF3A.toInt()) return null
        if (u16(4) != 0) return null
        val fileHdrSize = u16(8)
        val chunkHdrSize = u16(10)
        val blkSize = u32(12)
        val totalBlks = u32(16)
        val totalChunks = u32(20)
        if (fileHdrSize < 28 || chunkHdrSize < 12 || fileHdrSize > src.size) return null
        if (blkSize !in intArrayOf(4096, 8192, 16384, 32768, 65536)) return null
        if (totalBlks <= 0 || totalChunks <= 0) return null
        val outSize = totalBlks.toLong() * blkSize
        if (outSize > 512L * 1024 * 1024) return null
        val out = ByteArray(outSize.toInt())
        var pos = fileHdrSize
        var written = 0L
        var chunks = 0
        while (chunks < totalChunks) {
            if (pos < 0 || pos.toLong() + chunkHdrSize > src.size) return null
            // chunk_header: type@0, chunk_sz@4(块数), total_sz@8(含头的字节数), crc@12
            val type = u32(pos)
            val chunkBlocks = u32(pos + 4)
            val totalSize = u32(pos + 8)
            if (chunkBlocks <= 0 || totalSize < chunkHdrSize) return null
            if (pos.toLong() + totalSize > src.size) return null
            val body = pos + chunkHdrSize
            val bytes = chunkBlocks.toLong() * blkSize
            if (bytes <= 0 || written + bytes > outSize) return null
            val payload = totalSize.toLong() - chunkHdrSize
            when (type) {
                0xCAC1 -> { // raw
                    if (payload < bytes) return null
                    System.arraycopy(src, body, out, written.toInt(), bytes.toInt())
                }
                0xCAC2 -> { // fill：整块用 4 字节循环填充
                    if (payload < 4) return null
                    val v = byteArrayOf(src[body], src[body + 1], src[body + 2], src[body + 3])
                    var at = written.toInt()
                    val end = at + bytes.toInt()
                    while (at < end) {
                        out[at] = v[(at - written.toInt()) and 3]
                        at++
                    }
                }
                0xCAC3, 0xCAC4 -> { /* don't care / crc32：保持零 */ }
                else -> return null
            }
            written += bytes
            pos += totalSize
            chunks++
        }
        if (chunks != totalChunks || written != outSize) return null
        return out
    }
}
