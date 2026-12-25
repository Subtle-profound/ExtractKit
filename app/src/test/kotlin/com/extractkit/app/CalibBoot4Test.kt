package com.extractkit.app

import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** 一次性：标定用户给的 C:/Users/Admin/Downloads/boot (4).img（6.1.157 android14），产物落 refdata/calib/。 */
class CalibBoot4Test {

    @Test
    fun build() {
        val f = File("C:/Users/Admin/Downloads/boot (4).img")
        assumeTrue("fixture absent: " + f.path, f.isFile)
        val raw = f.readBytes()
        val info = BootImage.parseHeader(raw.copyOfRange(0, 4096))
        if (info == null) { println("[p] header null"); return }
        println("[p] ver=" + info.headerVersion + " kernel off=" + info.kernelOffset + " size=" + info.kernelSize + " page=" + info.pageSize)
        val image = raw.copyOfRange(info.kernelOffset.toInt(), info.kernelOffset.toInt() + info.kernelSize)
        val release = BootImage.kernelRelease(image)
        println("[p] release=" + release)
        if (release == null) return
        val btf = runCatching { BootImage.extractBtf(image)?.let { Btf.parse(it) } }.getOrNull()
        println("[p] btf=" + (btf != null))
        val found = KallsymsFinder.find(image)
        if (found == null) { println("[p] no kallsyms"); return }
        println("[p] base=0x" + java.lang.Long.toHexString(found.relativeBase) + " syms=" + found.symbols.size)
        val template = File("src/main/assets/payload/ek99491tracefs/ek99491tracefs-profile-6.6.json").readText()
        val built = WacomCalib.build(template, release, info.pageSize, image, found.relativeBase, found.symbols, btf)
        println("[p] derived=" + built.derived + " problems=" + built.problems.size + " notes=" + built.notes.size)
        built.problems.forEach { println("[!] " + it) }
        built.notes.forEach { println("[.] " + it) }
        val out = File("D:/deepseek work/refdata/calib/" + release + ".json")
        out.parentFile?.mkdirs()
        out.writeText(built.json)
        println("[p] wrote " + out.length() + " -> " + out.path)

        // ko-syms: header must carry this exact release, names from the family template.
        val symsTpl = File("src/main/assets/payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-g554929766a0d-abogki544555896-4k.txt").readText()
        val sym = WacomSyms.build(symsTpl, release, found.symbols)
        println("[p] syms=" + sym.symbols + " missing=" + sym.missing.size + " bytes=" + sym.text.length)
        sym.missing.forEach { println("[m] " + it) }
        val sout = File("D:/deepseek work/refdata/calib/ko-syms-" + release + ".txt")
        sout.writeText(sym.text)
        println("[p] wrote syms " + sout.length() + " -> " + sout.path)
    }
}