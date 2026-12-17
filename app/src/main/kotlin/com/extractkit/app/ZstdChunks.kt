package com.extractkit.app

import io.airlift.compress.zstd.ZstdDecompressor
import java.io.InputStream
import java.io.OutputStream

/**
 * 9.490: 分块 zstd 的 boot.img。
 *
 * 有些网盘/刷机站的 "boot.img" 不是「一个 zstd 流」，而是把原始镜像按 32 MiB 切块，
 * 每块单独压成一个 zstd frame，frame 写在自己那块的起始偏移上，块内剩余部分留空（洞）。
 * 例：100,663,296 B 的 boot.img = 3 块（0 / 32 MiB / 64 MiB），每块解出 32 MiB，
 * 头尾相接正好拼回原镜像。单个 ZstdInputStream 读到第一帧结束就会撞上零填充报
 * "Invalid magic prefix"，于是以前只能让用户去电脑上解。
 *
 * 做法：按块读、按块解。块首是 zstd magic 就解这一块，否则原样拷贝（洞就是零）。
 * 解之前得把块尾的零填充剪掉 —— 解码器不接受帧后面跟着垃圾字节，
 * 而帧尾可能自带 0 字节（checksum），所以剪完再按 +0..+8 试几刀。
 */
object ZstdChunks {

    const val BLOCK: Long = 32L * 1024 * 1024

    private val MAGIC = byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte())

    fun isZstdMagic(b: ByteArray, off: Int = 0): Boolean =
        b.size - off >= 4 &&
            b[off] == MAGIC[0] && b[off + 1] == MAGIC[1] &&
            b[off + 2] == MAGIC[2] && b[off + 3] == MAGIC[3]

    /**
     * 解一块：src[0..len) 是一帧 zstd 后面可能跟着零填充，结果写进 [dst]。
     * 返回解出的字节数；0 表示这块解不出来（调用方按原样拷贝或补零）。
     */
    fun decompressBlock(src: ByteArray, len: Int, dst: ByteArray): Int {
        if (len <= 0 || !isZstdMagic(src)) return 0
        var end = len
        while (end > 0 && src[end - 1].toInt() == 0) end--
        if (end < 8) return 0
        // 帧尾可能真的以 0 结尾，剪过头就往后补几刀再试
        for (extra in 0..8) {
            val use = end + extra
            if (use > len) break
            try {
                val n = ZstdDecompressor().decompress(src, 0, use, dst, 0, dst.size)
                if (n > 0) return n
            } catch (_: Throwable) {
                // 这一刀剪多了/剪少了：继续
            }
        }
        return 0
    }

    /**
     * 整文件按 [block] 解块。返回写出的总字节数；有任何 zstd 块解不开时返回 -1。
     * 单帧文件也能走这条路（块读不满就是最后一块，没有补零）。
     */
    fun decode(input: InputStream, out: OutputStream, block: Long = BLOCK, log: (String) -> Unit = {}): Long {
        require(block in 4096..(64L * 1024 * 1024)) { "块长不合法：" + block }
        val size = block.toInt()
        val src = ByteArray(size)
        val dst = ByteArray(size)
        var total = 0L
        var frames = 0
        var rawBlocks = 0
        var failed = 0
        while (true) {
            val n = readUpTo(input, src)
            if (n <= 0) break
            val last = n < size
            if (isZstdMagic(src)) {
                val w = decompressBlock(src, n, dst)
                if (w > 0) {
                    frames++
                    out.write(dst, 0, w)
                    total += w
                    // 块内对齐：解出的不足一块就补零，保证下一块偏移不漂（最后一块不补）
                    if (!last && w < size) {
                        pad(out, (size - w).toLong())
                        total += size - w
                    }
                } else {
                    // 认得出是 zstd 却解不开：不把未解压的压缩帧写进镜像；用等长零补位保持块对齐，
                    // 最后以 -1 通知调用方整份产物不可信（否则损坏帧会被当成 boot.img 数据）。
                    failed++
                    pad(out, n.toLong())
                    total += n
                }
            } else {
                rawBlocks++
                out.write(src, 0, n)
                total += n
            }
            if (last) break
        }
        log(
            "zstd 分块解压：frames=" + frames + " raw=" + rawBlocks +
                (if (failed > 0) " bad=" + failed else "") +
                " 共 " + (total / 1024 / 1024) + " MiB",
        )
        return if (failed > 0) -1L else total
    }

    private fun pad(out: OutputStream, n: Long) {
        val zeros = ByteArray(1 shl 16)
        var left = n
        while (left > 0) {
            val k = minOf(zeros.size.toLong(), left).toInt()
            out.write(zeros, 0, k)
            left -= k
        }
    }

    private fun readUpTo(input: InputStream, buf: ByteArray): Int {
        var n = 0
        while (n < buf.size) {
            val r = try { input.read(buf, n, buf.size - n) } catch (_: Throwable) { -1 }
            if (r <= 0) break
            n += r
        }
        return n
    }
}
