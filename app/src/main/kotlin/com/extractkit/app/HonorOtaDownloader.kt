package com.extractkit.app

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 9.596: 真实荣耀 OTA 远程抽包 —— 逐字节移植 honor-ota-img/honor_img/fetch_boot.py。
 * 走官方 CDN 的 HTTP Range，只拉 boot 分区数据段（约 12MB），本地解 bz2/xz 拼出完整 boot.img，
 * 经 MediaStore.Downloads 落到公共 Download/。全程不下载 7.77GB 整包。
 */
internal object HonorOtaDownloader {
    private const val HOST = "update-mobile.hihonorcdn.com"
    private const val UA = "curl/8.0.0"
    private val XZ_MAGIC = byteArrayOf(0xfd.toByte(), 0x37, 0x7a, 0x58, 0x5a, 0x00)

    class FetchException(message: String) : Exception(message)

    private const val MAX_DOWNLOAD = 1L shl 30   // 1 GiB 上限，防伪 Content-Length/恶意清单撑爆内存
    // 9.688：整包是 7.7 GiB 级的 zip，单独给上界（防伪 Content-Length），且整包不落内存、边读边写。
    private const val MAX_FULL = 10L shl 30

    data class Result(val displayName: String, val size: Long, val kernel: String?)

    interface Callback {
        fun onPhase(phase: String)
        fun onProgress(done: Long, total: Long, speedBps: Double)
        fun onDone(result: Result)
        fun onError(message: String)
    }

    // ── protobuf wire 解析（标准 varint，wt 0/1/2/5）──
    private fun readVarint(buf: ByteArray, start: Int): Pair<Long, Int> {
        var v = 0L; var shift = 0; var p = start
        while (true) {
            if (p >= buf.size) throw FetchException("varint 越界")
            if (shift >= 63) throw FetchException("varint 过长")
            val b = buf[p].toInt() and 0xff; p++
            v = v or ((b and 0x7f).toLong() shl shift)
            if (b and 0x80 == 0) return v to p
            shift += 7
        }
    }

    private fun parsePb(buf: ByteArray): Map<Int, List<Any>> {
        var pos = 0
        val fields = HashMap<Int, MutableList<Any>>()
        while (pos < buf.size) {
            val tr = readVarint(buf, pos); val tag = tr.first; pos = tr.second
            val fn = (tag ushr 3).toInt(); val wt = (tag and 7).toInt()
            val v: Any = when (wt) {
                0 -> { val r = readVarint(buf, pos); pos = r.second; r.first }
                2 -> { val r = readVarint(buf, pos); pos = r.second; val len = r.first
                    if (len < 0 || len > (buf.size - pos).toLong()) throw FetchException("protobuf 长度越界")
                    val b = buf.copyOfRange(pos, pos + len.toInt()); pos += len.toInt(); b }
                1 -> { if (buf.size - pos < 8) throw FetchException("protobuf fixed64 越界")
                    val b = buf.copyOfRange(pos, pos + 8); pos += 8; b }
                5 -> { if (buf.size - pos < 4) throw FetchException("protobuf fixed32 越界")
                    val b = buf.copyOfRange(pos, pos + 4); pos += 4; b }
                else -> throw FetchException("不支持的 wire type $wt")
            }
            fields.getOrPut(fn) { ArrayList() }.add(v)
        }
        return fields
    }

    // ── HTTP ──
    private fun open(url: String, range: String?): HttpURLConnection {
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = "GET"
        c.connectTimeout = 20000
        c.readTimeout = 45000
        c.setRequestProperty("User-Agent", UA)
        c.setRequestProperty("Accept-Encoding", "identity")
        if (range != null) c.setRequestProperty("Range", "bytes=$range")
        return c
    }

    /** 一次性小响应（filelist.xml / metadata，均 <400KB）。 */
    private fun httpBytes(url: String, range: String? = null, maxBytes: Long = 16L shl 20): ByteArray {
        val c = open(url, range)
        if (c.responseCode !in listOf(200, 206)) {
            c.disconnect()
            throw FetchException("HTTP ${c.responseCode} @ $url")
        }
        c.inputStream.use { ins ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = ins.read(buf)
                if (n <= 0) break
                if (out.size().toLong() + n > maxBytes) throw FetchException("HTTP 响应超过 ${maxBytes} 字节上限")
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }

    /** 流式下载 boot 数据段，按真实读取字节回调进度。 */
    private fun httpStream(
        url: String, range: String, baseDone: Long, grandTotal: Long,
        meter: SpeedMeter, cb: Callback,
    ): ByteArray {
        val c = open(url, range)
        // 这里发的是带 Range 的 CDN 请求：只接受 206（分段）。200 意味着服务端忽略了 Range，
        // 会把整个 7.7GiB OTA 当分段读，必须拒绝而不是继续消费。
        if (c.responseCode != 206) {
            c.disconnect()
            throw FetchException("HTTP ${c.responseCode}（期望 206 分段） @ $url")
        }
        val expected = c.contentLength
        val out = ByteArrayOutputStream(if (expected > 0) expected else 1 shl 20)
        val buf = ByteArray(128 * 1024)
        var n: Int; var read = 0L
        c.inputStream.use { ins ->
            while (ins.read(buf).also { n = it } > 0) {
                out.write(buf, 0, n); read += n
                if (read > MAX_DOWNLOAD) throw FetchException("下载段超过 ${MAX_DOWNLOAD} 字节上限")
                meter.add(read)
                cb.onProgress(baseDone + read, grandTotal, meter.bps())
            }
        }
        if (expected > 0 && read != expected.toLong())
            throw FetchException("下载不完整：期望 $expected 实际 $read")
        return out.toByteArray()
    }

    private class SpeedMeter {
        private var lastBytes = 0L
        private var lastT = System.currentTimeMillis()
        private var _bps = 0.0
        fun add(total: Long) {
            val now = System.currentTimeMillis(); val dt = now - lastT
            if (dt >= 150) {
                _bps = (total - lastBytes) * 1000.0 / dt
                lastBytes = total; lastT = now
            }
        }
        fun bps() = _bps
    }

    private fun readAll(ins: InputStream): ByteArray = ins.use { it.readBytes() }

    private fun writeZeros(raf: RandomAccessFile, count: Long) {
        val block = ByteArray(256 * 1024)
        var left = count
        while (left > 0) {
            val n = minOf(left, block.size.toLong()).toInt()
            raf.write(block, 0, n); left -= n
        }
    }

    // ── 主流程 ──
    fun fetch(ctx: Context, versionId: Long, part: String, cb: Callback) {
        try {
            val base = "https://$HOST/TDS/data/bl/files/v$versionId/f1/full"

            cb.onPhase("连接荣耀 CDN · 读取 filelist")
            val xml = String(httpBytes("$base/filelist.xml"), Charsets.UTF_8)
            fun tag(name: String) = Regex("<$name>([^<]+)</$name>").find(xml)?.groupValues?.get(1)
            val pOff = tag("payloadOffset")?.toLongOrNull()
                ?: throw FetchException("filelist 缺 payloadOffset")
            val mSize = tag("metadataSize")?.toLongOrNull()
                ?: throw FetchException("filelist 缺 metadataSize")
            val spath = tag("spath") ?: throw FetchException("filelist 缺 spath")
            val zipUrl = "$base/$spath"

            cb.onPhase("读取分区元数据 (${(mSize / 1024)} KB)")
            val meta = httpBytes(zipUrl, "$pOff-${pOff + mSize - 1}")
            if (meta.size < 24 || String(meta, 0, 4, Charsets.US_ASCII) != "CrAU")
                throw FetchException("不是有效的 CrAU payload")
            val bb = ByteBuffer.wrap(meta, 4, 20).order(ByteOrder.BIG_ENDIAN)
            bb.long // q1，跳过
            val mLen = bb.long
            val sLen = bb.int.toLong() and 0xffffffffL
            val absDataOff = pOff + 24 + mLen + sLen
            if (mLen < 0 || mLen > meta.size - 24)
                throw FetchException("CrAU manifest 长度越界 mLen=$mLen meta=${meta.size}")
            val manifest = parsePb(meta.copyOfRange(24, 24 + mLen.toInt()))
            val bs = (manifest[3]?.firstOrNull() as? Long ?: 4096L).toInt()

            var targetOps: List<Map<Int, List<Any>>>? = null
            for (raw in manifest[13] ?: emptyList()) {
                val p = parsePb(raw as ByteArray)
                val name = (p[1]?.firstOrNull() as? ByteArray)?.let { String(it, Charsets.UTF_8) }
                if (name == part) {
                    @Suppress("UNCHECKED_CAST")
                    targetOps = (p[8] ?: emptyList()).map { parsePb(it as ByteArray) }
                    break
                }
            }
            val ops = targetOps ?: throw FetchException("payload 中未找到分区 $part")

            val spans = ops.filter { (it[3]?.firstOrNull() as? Long ?: 0L) > 0L }.map {
                (it[2]?.firstOrNull() as? Long ?: 0L) to (it[3]?.firstOrNull() as? Long ?: 0L)
            }
            if (spans.isEmpty()) throw FetchException("分区 $part 无有效数据块")
            val minOff = spans.minOf { it.first }
            val maxEnd = spans.maxOf { it.first + it.second }
            val blobBytes = maxEnd - minOff
            val grandTotal = mSize + blobBytes

            cb.onPhase("下载 $part 分区数据 (${"%.1f".format(blobBytes / 1048576.0)} MB)")
            cb.onProgress(0, grandTotal, 0.0)
            val meter = SpeedMeter()
            val blob = httpStream(zipUrl, "${absDataOff + minOff}-${absDataOff + maxEnd - 1}",
                mSize, grandTotal, meter, cb)

            cb.onPhase("解压写出 boot.img (${"%.0f".format(maxEnd / 1048576.0)} MB)")
            val tmp = File(ctx.cacheDir, "honor_${part}_$versionId.img")
            val raf = RandomAccessFile(tmp, "rw")
            try {
            raf.setLength(0)
            for (op in ops) {
                val opType = op[1]?.firstOrNull() as? Long ?: 0L
                val dOff = op[2]?.firstOrNull() as? Long ?: 0L
                val dLen = op[3]?.firstOrNull() as? Long ?: 0L
                val extRaw = op[6]?.firstOrNull() as? ByteArray
                    ?: throw FetchException("op 缺 ext 字段")
                val ext = parsePb(extRaw)
                val dstBlock = ext[1]?.firstOrNull() as? Long ?: 0L
                val numBlocks = ext[2]?.firstOrNull() as? Long ?: 0L
                // 远端清单字段可用于把镜像写到 1 GiB 之外：先校验目标块范围再 seek/写零。
                if (dstBlock < 0 || numBlocks < 0 || bs <= 0)
                    throw FetchException("非法 AIM 目标范围 dstBlock=$dstBlock numBlocks=$numBlocks bs=$bs")
                val span = try { Math.multiplyExact(numBlocks, bs.toLong()) } catch (e: ArithmeticException) {
                    throw FetchException("AIM 目标范围溢出")
                }
                val dstOff = try { Math.multiplyExact(dstBlock, bs.toLong()) } catch (e: ArithmeticException) {
                    throw FetchException("AIM 目标偏移溢出")
                }
                val endOff = try { Math.addExact(dstOff, span) } catch (e: ArithmeticException) {
                    throw FetchException("AIM 目标范围溢出")
                }
                if (endOff > MAX_DOWNLOAD)
                    throw FetchException("解出的镜像超过 ${MAX_DOWNLOAD} 字节上限（目标结束偏移 $endOff）")
                raf.seek(dstOff)
                if (dLen == 0L) { writeZeros(raf, span); continue }
                if (dLen < 0 || endOff - dstOff > MAX_DOWNLOAD)
                    throw FetchException("AIM 目标范围超过上限")
                val from = (dOff - minOff).toInt()
                if (from < 0 || from + dLen.toInt() > blob.size)
                    throw FetchException("blob 偏移越界 from=$from len=$dLen size=${blob.size}")
                val chunk = blob.copyOfRange(from, from + dLen.toInt())
                val data = when {
                    opType == 0L -> chunk
                    opType == 1L -> readAll(BZip2CompressorInputStream(ByteArrayInputStream(chunk)))
                    opType == 8L || chunk.copyOfRange(0, minOf(6, chunk.size)).contentEquals(XZ_MAGIC) ->
                        readAll(XZCompressorInputStream(ByteArrayInputStream(chunk)))
                    else -> throw FetchException("未知 op_type=$opType")
                }
                if (dstOff + data.size > MAX_DOWNLOAD) throw FetchException("解出的镜像超过 ${MAX_DOWNLOAD} 字节上限")
                raf.write(data)
            }
            } catch (e: Exception) {
                tmp.delete()
                throw e
            } finally {
                runCatching { raf.close() }
            }

            // boot 校验 + 内核串：kernel 段可能压缩，复用 BootImage 解一层再搜。
            // 旧实现只读 kernel 段前 2MB 原始字节，这颗 boot 的版本串在 ~19MB 处，必然漏。
            var kernel: String? = null
            runCatching {
                FileInputStream(tmp).use { fis ->
                    val head = ByteArray(4096)
                    fis.read(head)
                    val info = BootImage.parseHeader(head)
                    if (info != null) {
                        val kb = BootImage.readKernel(fis, info, 64 * 1024 * 1024)
                        val (inflated, _) = BootImage.inflateKernel(kb)
                        BootImage.kernelRelease(inflated)?.let { kernel = "Linux version $it" }
                    }
                }
            }

            cb.onPhase("保存到 Download/")
            // 文件名 = 内核版本串（去掉 "Linux version " 前缀，取到首个空格），取不到才回落旧名。
            val kernelName = kernel?.removePrefix("Linux version ")?.substringBefore(" ")?.trim()
                ?.takeIf { it.isNotEmpty() && it.all { c -> c.isLetterOrDigit() || c == '.' || c == '-' || c == '_' } }
            val displayName = (kernelName ?: "boot_${part}_v$versionId") + ".img"
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, displayName)
                put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ExtractKit")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw FetchException("无法在 Download/ 创建文件")
            try {
                ctx.contentResolver.openOutputStream(uri)?.use { out ->
                    FileInputStream(tmp).use { it.copyTo(out) }
                } ?: throw FetchException("无法打开 Download/ 输出流")
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                ctx.contentResolver.update(uri, values, null, null)
            } catch (e: Exception) {
                runCatching { ctx.contentResolver.delete(uri, null, null) }
                throw e
            } finally {
                tmp.delete()
            }

            cb.onProgress(grandTotal, grandTotal, meter.bps())
            cb.onDone(Result(displayName, maxEnd, kernel))
        } catch (e: Exception) {
            cb.onError(e.message ?: e.javaClass.simpleName)
        }
    }
    /**
     * 9.688（用户 m11905）：整包原样落盘（Download/ExtractKit/xxx.zip）。
     *
     * 与 [fetch] 的区别：boot.img 走 Range 只取一段并解 payload；这里要的是 OTA 整包本身，
     * 所以先探测总长，再按 200 全量流式读，字节直接写进 MediaStore 输出流，不经过内存。
     * 总长优先取 Content-Range（先发 bytes=0-0），拿不到再退回 Content-Length。
     */
    fun fetchFull(ctx: Context, versionId: Long, cb: Callback, isCancelled: () -> Boolean = { false }) {
        try {
            val base = "https://$HOST/TDS/data/bl/files/v$versionId/f1/full"

            cb.onPhase("连接荣耀 CDN · 读取 filelist")
            val xml = String(httpBytes("$base/filelist.xml"), Charsets.UTF_8)
            fun tag(name: String) = Regex("<$name>([^<]+)</$name>").find(xml)?.groupValues?.get(1)
            val spath = tag("spath") ?: throw FetchException("filelist 缺 spath")
            val zipUrl = "$base/$spath"
            val name = spath.substringAfterLast('/').ifEmpty { "ota_v$versionId.zip" }

            cb.onPhase("探测整包大小")
            var total = 0L
            run {
                val c = open(zipUrl, "0-0")
                try {
                    if (c.responseCode == 206) {
                        val cr = c.getHeaderField("Content-Range")   // bytes 0-0/123456
                        total = cr?.substringAfterLast('/')?.trim()?.toLongOrNull() ?: 0L
                    } else if (c.responseCode == 200) {
                        total = c.contentLength.toLong()
                    }
                } finally {
                    c.disconnect()
                }
            }
            if (total <= 0L) throw FetchException("读不到整包总长（CDN 未返回 Content-Range）")
            if (total > MAX_FULL) throw FetchException("整包 $total 字节超过上限 $MAX_FULL")

            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, "application/zip")
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/ExtractKit")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw FetchException("无法在 Download/ 创建文件")
            var read = 0L
            try {
                cb.onPhase("下载整包 (" + "%.2f".format(total / 1073741824.0) + " GB)")
                cb.onProgress(0, total, 0.0)
                val c = open(zipUrl, null)
                // 这里必须是 200：整包不接受分段语义（否则读到的只是被截断的一段）。
                if (c.responseCode != 200) {
                    c.disconnect()
                    throw FetchException("HTTP " + c.responseCode + "（期望 200 整包） @ " + zipUrl)
                }
                val meter = SpeedMeter()
                val buf = ByteArray(128 * 1024)
                ctx.contentResolver.openOutputStream(uri)?.use { raw ->
                    val out = java.io.BufferedOutputStream(raw, 256 * 1024)
                    c.inputStream.use { ins ->
                        while (true) {
                            if (isCancelled()) throw FetchException("已取消")
                            val n = ins.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            read += n
                            if (read > MAX_FULL) throw FetchException("整包超过上限 $MAX_FULL")
                            meter.add(read)
                            cb.onProgress(read, total, meter.bps())
                        }
                    }
                    out.flush()
                } ?: throw FetchException("无法打开 Download/ 输出流")
                c.disconnect()
                if (read != total) throw FetchException("下载不完整：期望 " + total + " 实际 " + read)
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                ctx.contentResolver.update(uri, values, null, null)
            } catch (e: Exception) {
                runCatching { ctx.contentResolver.delete(uri, null, null) }
                throw e
            }

            cb.onProgress(total, total, 0.0)
            cb.onDone(Result(name, total, null))
        } catch (e: Exception) {
            cb.onError(e.message ?: e.javaClass.simpleName)
        }
    }
}
