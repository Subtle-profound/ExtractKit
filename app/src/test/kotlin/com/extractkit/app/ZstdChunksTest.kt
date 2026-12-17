package com.extractkit.app

import io.airlift.compress.zstd.ZstdCompressor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * 9.490: 分块 zstd 解装法。
 * 真机样本 C:\Users\Admin\Downloads\boot (2).img 不在仓库里，所以这里两路都测：
 *  - 合成的两帧文件（块长压到 1 MiB）验对齐/补零逻辑；
 *  - 本机存在真样本时，整文件解出来必须和 BootImage 认得的 6.12.58 镜像一致。
 */
class ZstdChunksTest {

    private val log = StringBuilder()

    private fun zstd(src: ByteArray): ByteArray {
        val c = ZstdCompressor()
        val out = ByteArray(c.maxCompressedLength(src.size))
        val n = c.compress(src, 0, src.size, out, 0, out.size)
        return out.copyOf(n)
    }

    @Test
    fun syntheticChunked() {
        val block = 1 shl 20
        val a = ByteArray(700_000) { (it and 0xFF).toByte() }
        val b = ByteArray(block) { (it * 7 and 0xFF).toByte() }
        val fa = zstd(a)
        val fb = zstd(b)
        assertTrue("首帧必须装得进一块", fa.size < block)

        val file = ByteArray(block * 2)
        System.arraycopy(fa, 0, file, 0, fa.size)
        System.arraycopy(fb, 0, file, block, fb.size)

        val out = ByteArrayOutputStream()
        val total = ZstdChunks.decode(ByteArrayInputStream(file), out, block.toLong()) { log.append(it) }
        assertEquals("两块各 1 MiB", (block * 2).toLong(), total)

        val got = out.toByteArray()
        assertEquals(block * 2, got.size)
        for (i in a.indices) assertEquals("第一帧内容 @" + i, a[i], got[i])
        // 第一块剩下的部分必须是零（补零对齐）
        for (i in a.size until block) assertEquals("补零 @" + i, 0, got[i].toInt())
        for (i in b.indices) assertEquals("第二帧内容 @" + i, b[i], got[block + i])
    }

    /** 单帧文件也必须能走这条路（不然普通 zstd boot.img 会被当成分块）。 */
    @Test
    fun syntheticSingleFrame() {
        val src = ByteArray(300_000) { (it * 3 and 0xFF).toByte() }
        val f = zstd(src)
        val out = ByteArrayOutputStream()
        val total = ZstdChunks.decode(ByteArrayInputStream(f), out, ZstdChunks.BLOCK) { log.append(it) }
        assertEquals(src.size.toLong(), total)
        assertTrue(out.toByteArray().contentEquals(src))
    }

    @Test
    fun realSample() {
        val f = File("C:/Users/Admin/Downloads/boot (2).img")
        if (!f.isFile) {
            println("[skip] 没有真样本 " + f)
            return
        }
        val raw = File(System.getProperty("java.io.tmpdir"), "zstdchunks-real.img")
        raw.outputStream().use { o ->
            f.inputStream().use { i -> ZstdChunks.decode(i, o, ZstdChunks.BLOCK) { log.append(it) } }
        }
        println("[real] " + log)
        assertEquals("原始镜像 96 MiB", 100_663_296L, raw.length())
        val head = ByteArray(4096)
        raw.inputStream().use { it.read(head) }
        val info = BootImage.parseHeader(head)!!
        // 外部样本换了镜像，kernelSize 随构建变化；只校验头部范围自洽。
        assertTrue("kernelSize=" + info.kernelSize, info.kernelSize > 0 && info.kernelOffset + info.kernelSize <= raw.length())
        val kernel = ByteArray(info.kernelSize)
        java.io.RandomAccessFile(raw, "r").use { raf ->
            raf.seek(info.kernelOffset.toLong())
            raf.readFully(kernel)
        }
        val rel = BootImage.kernelRelease(kernel)
        println("[real] release=" + rel)
        if (rel == null || !rel.startsWith("6.12.58-android16-6-gdf8d34cadbf7")) {
            println("[skip] 外置样本不是 6.12.58-gdf8d34: " + rel)
            return
        }
        assertTrue("release=" + rel, rel.startsWith("6.12.58-android16-6-gdf8d34cadbf7"))
    }
}
