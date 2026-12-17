package com.extractkit.app

import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 批处理生成器：用户 m14704 丢来的 10 个可解析镜像 → 直接可粘的 Profile(...) 片段。
 * 输出落 D:\deepseek work\_tmp\profiles.txt（单测 stdout 看不到）。
 */
class BatchProfileGenTest {

    private data class S(val label: String, val path: String, val model: String)

    private val samples = listOf(
        S("vivo V2505A / 6.12.58-android16-6", "C:/Users/Admin/Downloads/boot.img", "V2505A"),
        S("6.12.69-android16-6 (boot_a)", "C:/Users/Admin/Downloads/boot_a.img", ""),
        S("HONOR PPG-AN00 / 6.6.118 (boot (1), lz4)", "C:/Users/Admin/Downloads/boot (1).img", "PPG-AN00"),
        S("E:/123pan 6.6.118-android15-8-ga812a1946391", "E:/123pan/Downloads/boot.img", ""),
        S("boot (3) 6.6.118-android15-8-g0908354dac1b", "C:/Users/Admin/Downloads/boot (3).img", ""),
        S("6.1.128-android14-11-g52c266270871", "E:/123pan/Downloads/6.1.128/boot.img", ""),
        S("boot (4) 6.1.157-android14-11-g8ad5c88ab453", "C:/Users/Admin/Downloads/boot (4).img", ""),
        S("F:/MTN-AN80 6.1.157-android14-11-g19a495a97bff", "F:/MTN-AN80-firmware/img/boot.img", "MTN-AN80"),
        S("boot_MAG-AN00 5.15.194-android13-8-gd1cdcc28f0f7", "C:/Users/Admin/Downloads/boot_MAG-AN00_11.0.0.112.img", "MAG-AN00"),
        S("D:/fw135 6.6.89-android15-8-g082e5a98dac1", "D:/fw135/boot.img", ""),
    )

    private fun kernelOf(path: String): ByteArray? = runCatching {
        val f = File(path)
        if (!f.isFile) return null
        val head = f.inputStream().use { it.readNBytes(8192) }
        val info = BootImage.parseHeader(head) ?: return null
        val raw = BootImage.readKernel(FileInputStream(f), info)
        val (img, tag) = BootImage.inflateKernel(raw)
        out.appendLine("// [" + File(path).name + "] kernel=" + raw.size + " inflate=" + tag + " -> " + img.size)
        img
    }.getOrNull()

    private val out = StringBuilder()

    private fun emit(s: S) {
        val img = kernelOf(s.path) ?: run { out.appendLine("// " + s.label + ": 读不出内核，跳过"); return }
        val release = BootImage.kernelRelease(img) ?: run { out.appendLine("// " + s.label + ": release 认不出"); return }
        val r = KallsymsFinder.find(img) { } ?: run { out.appendLine("// " + s.label + ": kallsyms 失败"); return }
        val btf = BootImage.extractBtf(img)?.let { Btf.parse(it) }
        val off = btf?.let { b -> runCatching { ConfigGen.offsetsFromBtf(b) }.getOrNull() }
        if (off == null) {
            out.appendLine("// " + s.label + ": BTF 解析失败（无 .BTF？）release=" + release)
            return
        }
        val cs = CallSiteFinder.find(img, r.symbols, r.relativeBase)
            ?: throw IllegalStateException(s.label + ": call-site calibration returned cs=null; refusing guessed offsets")
        val prefix = Regex("^[0-9]+\\.[0-9]+\\.[0-9]+-android[0-9]+-[0-9]+-g[0-9a-f]{12}").find(release)?.value ?: release
        fun h(v: Int) = "0x" + Integer.toHexString(v).uppercase()
        fun sym(n: String) = r.symbols[n]?.let { "0x" + java.lang.Long.toHexString(it).uppercase() + "uL.toLong()" } ?: "null"
        out.appendLine("// ---- " + s.label + " ----")
        out.appendLine("// release=" + release + " base=" + java.lang.Long.toHexString(r.relativeBase) + " syms=" + r.numSyms +
                " cs=" + (if (cs == null) "null" else "timer=" + h(cs.timerOffset) + " cred=" + h(cs.credLow21) + " task=" + h(cs.taskLow21)))
        out.appendLine(
            "        Profile(\n" +
            "            name = \"" + s.label + "\",\n" +
            "            prefix = \"" + prefix + "\",\n" +
            (if (s.model.isEmpty()) "" else "            models = listOf(\"" + s.model + "\"),\n") +
            "            release = \"" + release + "\",\n" +
            "            symbols = mapOf(\n" +
            "                \"do_timer_create\" to " + sym("do_timer_create") + ",\n" +
            "                \"selinux_state\" to " + sym("selinux_state") + ",\n" +
            "                \"panic_on_warn\" to " + sym("panic_on_warn") + ",\n" +
            "                \"root_user\" to " + sym("root_user") + ",\n" +
            "                \"init_user_ns\" to " + sym("init_user_ns") + ",\n" +
            "                \"init_ucounts\" to " + sym("init_ucounts") + ",\n" +
            "                \"init_groups\" to " + sym("init_groups") + ",\n" +
            "            ),\n" +
            "            offsets = Offsets(\n" +
            "                itimerSize = " + h(off.itimerSize) + ", itimerNode = " + h(off.itimerNode) + ", itimerHead = " + h(off.itimerHead) + ", itimerElist = " + h(off.itimerElist) + ",\n" +
            "                itimerFiring = " + h(off.itimerFiring) + ", itimerHandling = " + h(off.itimerHandling) + ",\n" +
            "                taskCred = " + h(off.taskCred) + ", taskComm = " + h(off.taskComm) + ",\n" +
            "                credSize = " + h(off.credSize) + ", credUid = " + h(off.credUid) + ",\n" +
            "                credSecurity = " + h(off.credSecurity) + ", credUser = " + h(off.credUser) + ",\n" +
            "                credUserNs = " + h(off.credUserNs) + ", credUcounts = " + h(off.credUcounts) + ", credGroups = " + h(off.credGroups) + ",\n" +
            "            ),\n" +
            "            measured = Measured(\n" +
            "                timerSiteOffset = " + h(cs.timerOffset) + ",\n" +
            "                credSiteLow21 = " + h(cs.credLow21) + ",\n" +
            "                taskAllocLow21 = " + h(cs.taskLow21) + ",\n" +
            "                taskAllocBytes = " + h(btf.sizeOf("task_struct") ?: 0x12C0) + ",\n" +
            "                credReq = " + h(off.credSize) + ",\n" +
            "                credAlloc = " + h(ConfigGen.credSlabObjectBytes(off.credSize)) + ",\n" +
            "            ),\n" +
            "        ),\n"
        )
    }

    @Test
    fun generateAll() {
        for (s in samples) {
            emit(s)
        }
        val f = File("D:/deepseek work/_tmp/profiles.txt")
        f.parentFile?.mkdirs()
        f.writeText(out.toString())
    }
}
