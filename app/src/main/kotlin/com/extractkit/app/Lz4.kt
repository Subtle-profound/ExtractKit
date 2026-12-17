package com.extractkit.app

/**
 * 9.405: 有些机型的 boot.img 里 kernel 段是压缩的（HONOR/高通系常见 legacy lz4 frame，
 * GKI 也有标准 lz4 frame 和 gzip）。标定要扫 kallsyms 和 .BTF，必须先把这一段解开。
 *
 * 只做解压，不做压缩；纯 Kotlin，无依赖（NDK 里没有 lz4，App 也不想为一个解压器塞 .so）。
 * 解码失败（截断、越界、坏 offset、坏帧头）一律返回 null，绝不返回半截结果。
 */
internal object Lz4 {

    /** 解压输出上限，防止畸形帧把堆撑爆。 */
    private const val MAX_OUTPUT = 512L * 1024 * 1024

    /** 自增长输出缓冲；块解码可以回读已写出的字节（linked blocks）。 */
    private class Sink(capacity: Int) {
        var buf = ByteArray(capacity)
        var len = 0

        fun ensure(extra: Long): Boolean {
            val need = len.toLong() + extra
            if (need <= buf.size) return true
            if (need > MAX_OUTPUT) return false
            var cap = buf.size.toLong()
            while (cap < need) cap = if (cap < (1 shl 20)) cap * 2 else cap + (cap shr 1)
            if (cap > MAX_OUTPUT) cap = MAX_OUTPUT
            if (cap < need) return false
            buf = buf.copyOf(cap.toInt())
            return true
        }

        fun finish(): ByteArray = buf.copyOf(len)
    }

    private fun le32(src: ByteArray, at: Int): Int =
        (src[at].toInt() and 0xFF) or
            ((src[at + 1].toInt() and 0xFF) shl 8) or
            ((src[at + 2].toInt() and 0xFF) shl 16) or
            ((src[at + 3].toInt() and 0xFF) shl 24)

    private fun initialCapacity(src: ByteArray): Int =
        maxOf(src.size.toLong() * 3, 1L shl 22).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    /**
     * 解一个 LZ4 block，直接写进 sink（支持回读）。
     * independent=true 时只允许回读本块已产出的字节；否则允许回读之前块（linked blocks）。
     * 返回 false 表示块数据畸形。
     */
    private fun decodeBlock(src: ByteArray, from: Int, to: Int, sink: Sink, independent: Boolean): Boolean {
        var ip = from
        val start = sink.len
        while (ip < to) {
            val token = src[ip++].toInt() and 0xFF
            var lit = (token ushr 4).toLong()
            if (lit == 15L) {
                while (true) {
                    if (ip >= to) return false
                    val b = src[ip++].toInt() and 0xFF
                    lit += b
                    if (b != 255) break
                }
            }
            if (lit > (to - ip).toLong()) return false
            if (lit > 0) {
                if (!sink.ensure(lit)) return false
                System.arraycopy(src, ip, sink.buf, sink.len, lit.toInt())
                sink.len += lit.toInt()
                ip += lit.toInt()
            }
            if (ip >= to) break // 最后一个序列只有字面量
            if (ip + 2 > to) return false
            val offset = (src[ip].toInt() and 0xFF) or ((src[ip + 1].toInt() and 0xFF) shl 8)
            ip += 2
            var match = (token and 0x0F).toLong()
            if (match == 15L) {
                while (true) {
                    if (ip >= to) return false
                    val b = src[ip++].toInt() and 0xFF
                    match += b
                    if (b != 255) break
                }
            }
            match += 4
            val limit = if (independent) sink.len - start else sink.len
            if (offset <= 0 || offset > limit) return false
            if (!sink.ensure(match)) return false
            val m = match.toInt()
            var mp = sink.len - offset
            if (offset >= m) {
                System.arraycopy(sink.buf, mp, sink.buf, sink.len, m)
                sink.len += m
            } else {
                var remaining = m
                while (remaining-- > 0) sink.buf[sink.len++] = sink.buf[mp++]
            }
        }
        return true
    }

    /** legacy frame: 0x184C2102 之后是一串 [le32 size][block]，size 高位置 1 表示未压缩。 */
    fun legacy(src: ByteArray): ByteArray? {
        if (src.size < 8) return null
        val sink = Sink(initialCapacity(src))
        var ip = 4
        var ended = false
        while (ip + 4 <= src.size) {
            val raw = le32(src, ip)
            ip += 4
            if (raw == 0) { ended = true; break }
            val plain = raw and 0x7FFFFFFF
            if (plain <= 0 || plain > src.size - ip) return null
            if (raw < 0) {
                if (!sink.ensure(plain.toLong())) return null
                System.arraycopy(src, ip, sink.buf, sink.len, plain)
                sink.len += plain
            } else if (!decodeBlock(src, ip, ip + plain, sink, independent = false)) {
                return null
            }
            ip += plain
        }
        if (!ended) {
            // 帧以 EOF 结束：允许尾部 1~3 个零填充，其余视为截断。
            while (ip < src.size) if (src[ip++].toInt() != 0) return null
        }
        return if (sink.len > 0) sink.finish() else null
    }

    /** standard frame: 0x184D2204 + FLG/BD[/contentSize][/dictID]/HC，块同样 [le32 size]。 */
    fun frame(src: ByteArray): ByteArray? {
        if (src.size < 7) return null
        val sink = Sink(initialCapacity(src))
        var ip = 4
        val flg = src[ip].toInt() and 0xFF
        val bd = src[ip + 1].toInt() and 0xFF
        if ((flg ushr 6) != 1) return null
        val maxBlock = when ((bd ushr 4) and 0x07) {
            4 -> 64 * 1024
            5 -> 256 * 1024
            6 -> 1 shl 20
            7 -> 4 shl 20
            else -> return null
        }
        ip += 2
        if (flg and 0x08 != 0) ip += 8 // content size
        if (flg and 0x01 != 0) ip += 4 // dict id
        ip += 1 // header checksum
        if (ip > src.size) return null
        val independent = flg and 0x20 != 0
        val blockChecksum = flg and 0x10 != 0
        val contentChecksum = flg and 0x04 != 0
        while (true) {
            if (ip + 4 > src.size) return null
            val raw = le32(src, ip)
            ip += 4
            if (raw == 0) { // end mark
                if (contentChecksum) {
                    if (ip + 4 > src.size) return null
                    ip += 4
                }
                break
            }
            val plain = raw and 0x7FFFFFFF
            if (plain <= 0 || plain > maxBlock || plain > src.size - ip) return null
            if (raw < 0) {
                if (!sink.ensure(plain.toLong())) return null
                System.arraycopy(src, ip, sink.buf, sink.len, plain)
                sink.len += plain
            } else if (!decodeBlock(src, ip, ip + plain, sink, independent)) {
                return null
            }
            ip += plain
            if (blockChecksum) {
                if (ip + 4 > src.size) return null
                ip += 4
            }
        }
        return if (sink.len > 0) sink.finish() else null
    }
}
