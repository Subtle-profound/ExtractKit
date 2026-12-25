package com.extractkit.app

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Kallsyms515DumpTest {
    @Test fun dump515Images() {
        val root = File("D:/deepseek work/analysis/k515")
        val names = listOf("5.15.194.a.Image", "5.15.197.Image")
        org.junit.Assume.assumeTrue("本机缺少 5.15 镜像，跳过符号表转储", names.all { File(root, it).isFile })
        for (name in names) {
            val image = File(root, name)
            val r = KallsymsFinder.find(image.readBytes())
            assertNotNull(name, r)
            assertTrue(name + " too few " + r!!.symbols.size, r.symbols.size > 50000)
            File(root, name.removeSuffix(".Image") + ".syms.txt").bufferedWriter().use { w ->
                for ((symbol, addr) in r.symbols) w.appendLine(String.format("%016x %s", addr, symbol))
            }
            println("515DUMP " + name + " symbols=" + r.symbols.size + " base=" + java.lang.Long.toHexString(r.relativeBase))
        }
    }
}
