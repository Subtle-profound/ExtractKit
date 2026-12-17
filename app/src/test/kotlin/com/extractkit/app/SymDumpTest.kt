package com.extractkit.app

import org.junit.Test
import org.junit.Assume.assumeTrue
import java.io.File

/** 9.525 一次性：把 stock_boot_b.img 的 kallsyms 全名表落盘，供 node 侧核对管理器 ko 的未定义导入。 */
class SymDumpTest {
    @Test
    fun dump() {
        val f = File("C:/Users/Admin/Downloads/stock_boot_b.img")
        assumeTrue("fixture image absent: " + f.path, f.exists())
        val out = File("D:/deepseek work/_tmp/g264/syms.txt")
        val raw = f.readBytes()
        val info = BootImage.parseHeader(raw.copyOfRange(0, 4096)) ?: error("header")
        val img = raw.copyOfRange(info.kernelOffset.toInt(), info.kernelOffset.toInt() + info.kernelSize)
        val found = KallsymsFinder.find(img) ?: error("kallsyms")
        val sb = StringBuilder(found.symbols.size * 32)
        for ((k, v) in found.symbols) sb.append(k).append(' ').append(java.lang.Long.toHexString(v)).append('\n')
        out.writeText(sb.toString())
        println("dumped " + found.symbols.size + " -> " + out.path)
    }
}
