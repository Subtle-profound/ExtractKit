package com.extractkit.app
import org.junit.Test
import java.io.File
class SweepImagesTmpTest {
    @Test fun sweep() {
        val out = StringBuilder()
        val dirs = listOf(File("../../analysis/kernels"), File("../../analysis"))
        val files = LinkedHashSet<File>()
        for (d in dirs) d.listFiles { f -> f.isFile && f.name.endsWith(".Image") }?.let { files.addAll(it) }
        org.junit.Assume.assumeTrue("本机没有 analysis 镜像，跳过一次性扫描", files.isNotEmpty())
        for (f in files.sortedBy { it.name }) {
            val t0 = System.currentTimeMillis()
            val raw = f.readBytes()
            val r = runCatching {
                var img = raw
                var note = ""
                val hit = (0 until minOf(raw.size - 4, 64)).firstOrNull { raw[it].toInt() and 0xFF == 0x02 && raw[it + 1].toInt() and 0xFF == 0x21 && raw[it + 2].toInt() and 0xFF == 0x4C && raw[it + 3].toInt() and 0xFF == 0x18 }
                if (hit != null && hit > 0) {
                    val t1 = System.currentTimeMillis()
                    img = Lz4.legacy(raw.copyOfRange(hit, raw.size)) ?: error("lz4 decode failed")
                    note = " inflated@" + hit + "=" + img.size + "B " + (System.currentTimeMillis() - t1) + "ms rel=" + BootImage.kernelRelease(img)
                }
                KallsymsFinder.find(img) to note
            }
            val v = r.getOrNull()?.first
            out.append(f.name).append(" -> ").append(if (v == null) "FAIL " + r.exceptionOrNull()?.message else "n=" + v.numSyms + " base=" + java.lang.Long.toHexString(v.relativeBase) + " _stext=" + v.symbols["_stext"]?.let { java.lang.Long.toHexString(it) }).append(r.getOrNull()?.second ?: "").append(" ").append(System.currentTimeMillis() - t0).append("ms\n")
        }
        File("../../analysis/kernels_sweep.txt").writeText(out.toString())
    }
}
