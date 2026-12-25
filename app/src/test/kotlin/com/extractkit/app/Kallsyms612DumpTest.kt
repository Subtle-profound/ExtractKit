package com.extractkit.app

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Kallsyms612DumpTest {
    @Test fun dump612Image() {
        val root = File("D:/deepseek work/analysis/k61258")
        val image = File(root, "g142.Image")
        org.junit.Assume.assumeTrue("本机缺少 g142 镜像，跳过符号表转储", image.isFile)
        val r = KallsymsFinder.find(image.readBytes())
        assertNotNull("g142 Image must decode", r)
        assertTrue("g142 too few " + r!!.symbols.size, r.symbols.size > 50000)
        File(root, "g142.syms.txt").bufferedWriter().use { w ->
            for ((symbol, addr) in r.symbols) w.appendLine(String.format("%016x %s", addr, symbol))
        }
        println("612DUMP symbols=" + r.symbols.size + " base=" + java.lang.Long.toHexString(r.relativeBase) + " numSyms=" + r.numSyms)
    }
}
