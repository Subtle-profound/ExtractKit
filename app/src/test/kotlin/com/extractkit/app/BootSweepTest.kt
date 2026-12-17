package com.extractkit.app

import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.util.zip.ZipFile

/**
 * 一次性普查：把本地攒的 boot 镜像/固件包全过一遍真实解析链路
 * （containerOf -> parseHeader -> readKernel -> inflateKernel -> kernelRelease / extractBtf），
 * 结果写文件，供人工核对解析器覆盖面。
 */
class BootSweepTest {

    private val paths = listOf(
        "C:\\Users\\Admin\\Downloads\\boot (4).img",
        "C:\\Users\\Admin\\Downloads\\boot (3).img",
        "C:\\Users\\Admin\\Downloads\\boot_a.img",
        "C:\\Users\\Admin\\Downloads\\boot (2).img",
        "C:\\Users\\Admin\\Downloads\\boot (1).img",
        "C:\\Users\\Admin\\Downloads\\boot.img",
        "C:\\Users\\Admin\\Downloads\\boot_MAG-AN00_11.0.0.112.img",
        "D:\\fw135\\boot.img",
        "F:\\MTN-AN80-firmware\\img\\boot.img",
        "E:\\123pan\\Downloads\\boot.img",
        "E:\\123pan\\Downloads\\6.1.128\\boot.img",
    )

    private val zips = listOf(
        "E:\\123pan\\Downloads\\BSN-AN00 10.0.0.116(C00E110R101P1)_Firmware_MagicOS 10.0_0501AKLY.zip",
        "E:\\123pan\\Downloads\\高维禁用_SER-AN00 11.0.0.110(SP9C00E110R404P1)_Firmware_general_MagicOS 11.0_0501AJMJ.zip",
    )

    private fun hex(b: ByteArray, n: Int = 8) =
        (0 until minOf(n, b.size)).joinToString("") { "%02x".format(b[it]) }

    @Test
    fun sweep() {
        val sb = StringBuilder()
        for (p in paths) {
            val f = File(p)
            if (!f.isFile) { sb.appendLine("MISS  " + p); continue }
            val head = f.inputStream().use { it.readNBytes(8192) }
            val container = BootImage.containerOf(head)
            val info = runCatching { BootImage.parseHeader(head) }.getOrNull()
            val unsup = runCatching { BootImage.parseHeader(head) }.exceptionOrNull()
            val line = StringBuilder()
            line.append(f.name).append("  ").append(f.length())
            line.append("  head=").append(hex(head))
            if (container != null) {
                line.append("  container=").append(container)
                // 尝试按容器解开后再走一遍
                sb.appendLine(line)
                sb.appendLine("      hint=" + BootImage.containerHint(container))
                continue
            }
            if (info == null) {
                line.append("  parseHeader=null")
                if (unsup is BootImage.Unsupported) line.append("  unsupported=").append(unsup.message)
                sb.appendLine(line)
                continue
            }
            line.append("  v=").append(info.headerVersion)
                .append(" page=").append(info.pageSize)
                .append(" ksize=").append(info.kernelSize)
                .append(" koff=").append(info.kernelOffset)
            var kernBytes = ByteArray(0)
            var tag: String? = null
            runCatching {
                FileInputStream(f).use { fin ->
                    val k = BootImage.readKernel(fin, info)
                    val (b, t) = BootImage.inflateKernel(k)
                    kernBytes = b; tag = t
                }
            }.onFailure { line.append("  readKernel_err=").append(it.message) }
            line.append("  kernel=").append(kernBytes.size)
                .append(" inflate=").append(tag ?: "none")
                .append(" kmagic=").append(hex(kernBytes, 8))
            val rel = BootImage.kernelRelease(kernBytes)
            line.append("  release=").append(rel ?: "?")
            val btf = BootImage.extractBtf(kernBytes)
            line.append("  btf=").append(btf?.size ?: 0)
            sb.appendLine(line)
            // 只有 6.12 那两份跑一遍 kallsyms，成本高
            if (rel != null && rel.startsWith("6.12")) {
                val t0 = System.currentTimeMillis()
                val ks = runCatching { KallsymsFinder.find(kernBytes) {} }.getOrNull()
                sb.appendLine("      kallsyms=" + (ks?.symbols?.size ?: -1) +
                    " base=0x" + java.lang.Long.toHexString(ks?.relativeBase ?: 0L) +
                    " ms=" + (System.currentTimeMillis() - t0))
            }
        }
        for (z in zips) {
            val f = File(z)
            if (!f.isFile) { sb.appendLine("MISS  " + z); continue }
            sb.appendLine("ZIP   " + f.name + "  " + f.length())
            runCatching {
                ZipFile(f).use { zf ->
                    val hits = zf.entries().asSequence()
                        .filter { it.name.endsWith(".img", true) && it.name.contains("boot", true) }
                        .map { it.name + " (" + it.size + ")" }.toList()
                    sb.appendLine("      boot*.img entries=" + hits.size + " " + hits.take(6))
                }
            }.onFailure { sb.appendLine("      zip_err=" + it.message) }
        }
        val out = File("D:\\deepseek work\\_tmp\\sweep.txt")
        out.parentFile?.mkdirs()
        out.writeText(sb.toString())
        println(sb.toString())
    }
}
