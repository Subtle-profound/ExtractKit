package com.extractkit.app

import org.junit.Test
import java.io.File

/**
 * 一次性生成器：用户 m20926 给的 stock_boot_b.img（6.1.157-android14-11-g2646292297b1）
 * 的 99491/53361 四份资产。
 *
 * 先用 boot_a（g19a495a97bff，profile 已在表内）反证五个锚点公式，再对目标镜像出件。
 */
class StockBGenTest {

    private val ref = File("C:/Users/Admin/Downloads/boot (4).img")
    private val tgt = File("C:/Users/Admin/Downloads/stock_boot_b.img")
    private val outDir = File("D:/deepseek work/_tmp/g264")
    private val log = StringBuilder()

    private fun say(s: String) { log.appendLine(s); println(s) }

    private class Img(
        val release: String,
        val pageSize: Int,
        val image: ByteArray,
        val base: Long,
        val numSyms: Int,
        val syms: Map<String, Long>,
        val btf: Btf?,
    )

    private fun load(f: File): Img? {
        if (!f.isFile) { say("! missing " + f.path); return null }
        val raw = f.readBytes()
        val info = BootImage.parseHeader(raw.copyOfRange(0, 4096)) ?: run { say("! header " + f.name); return null }
        val image = raw.copyOfRange(info.kernelOffset.toInt(), info.kernelOffset.toInt() + info.kernelSize)
        val release = BootImage.kernelRelease(image) ?: run { say("! release " + f.name); return null }
        val found = KallsymsFinder.find(image) ?: run { say("! kallsyms " + f.name); return null }
        val btf = runCatching { BootImage.extractBtf(image)?.let { Btf.parse(it) } }.getOrNull()
        say("== " + f.name + " : ver=" + info.headerVersion + " ksize=" + info.kernelSize + " page=" + info.pageSize +
            " release=" + release + " base=0x" + java.lang.Long.toHexString(found.relativeBase) +
            " numSyms=" + found.numSyms + " btf=" + (btf != null))
        return Img(release, info.pageSize, image, found.relativeBase, found.numSyms, found.symbols, btf)
    }

    private fun h(v: Long?) = if (v == null) "null" else "0x" + java.lang.Long.toHexString(v)

    private fun anchors(im: Img): Map<String, Long?> = linkedMapOf(
        "uhid_device_add_worker" to im.syms["uhid_device_add_worker"],
        "selinux_state" to im.syms["selinux_state"],
        "prepare_creds" to im.syms["prepare_creds"],
        "sock_alloc_send_pskb" to im.syms["sock_alloc_send_pskb"],
        "core_pattern" to im.syms["core_pattern"],
        "sig_enforce" to im.syms["sig_enforce"],
    )

    @Test
    fun gen() {
        outDir.mkdirs()
        val a = load(ref)
        val b = load(tgt)
        if (a == null || b == null) { File(outDir, "log.txt").writeText(log.toString()); return }

        // ---- 1. 用 boot (4).img 反证公式（表内 g8ad5c88ab453 的既有值；sig_enforce 取 g12ec 那条的锚点）----
        val expect = linkedMapOf<String, Long>(
            "worker_cfi_link" to 0xffffffc008e9dfb0uL.toLong(),
            "selinux_link" to 0xffffffc00a6fde40uL.toLong(),
            "cred_alloc_link" to 0xffffffc00808de68uL.toLong(),
            "skbdata_link" to 0xffffffc00812cb20uL.toLong(),
            "target_link" to 0xffffffc00a4932a4uL.toLong(),
            "sig_enforce_link" to 0xffffffc00a45dc60uL.toLong(),
        )
        val sa = anchors(a)
        val calc = linkedMapOf(
            "worker_cfi_link" to sa["uhid_device_add_worker"],
            "selinux_link" to sa["selinux_state"],
            "cred_alloc_link" to sa["prepare_creds"]?.plus(0x20),
            "skbdata_link" to sa["sock_alloc_send_pskb"]?.plus(0x78),
            "target_link" to sa["core_pattern"]?.plus(0xf4),
            "sig_enforce_link" to sa["sig_enforce"],
        )
        say("---- 公式反证（boot_a 6.1.157-g19a495a97bff）----")
        for ((k, v) in calc) {
            val e = expect[k]
            say((if (e == v) "[ok] " else "[!!] ") + k + " expect=" + h(e) + " calc=" + h(v))
        }
        if (sa["sig_enforce"] == null) {
            say("[..] sig_enforce 不叫这个名字，候选：" + a.syms.keys.filter { it.contains("sig_enforce") }.take(8))
        }

        // ---- 1b. 锚点落点：最近的 kallsyms 名字 ----
        val sortedB = b.syms.entries.sortedBy { it.value }
        fun near(v: Long?): String {
            if (v == null) return "null"
            var best: Map.Entry<String, Long>? = null
            for (e in sortedB) { if (e.value <= v) best = e else break }
            return "+" + java.lang.Long.toHexString(v - (best?.value ?: 0L)) + " from " + (best?.key ?: "?") + "(" + h(best?.value) + ")"
        }
        say("---- 锚点落点（stock_boot_b.img）----")
        for ((k, v) in anchors(b)) say("  " + k + " = " + h(v) + "  " + near(v))

        // ---- 2. 结构偏移（BTF）对照 ----
        val off = b.btf?.let { runCatching { ConfigGen.offsetsFromBtf(it) }.getOrNull() }
        say("---- BTF（stock_boot_b.img）----")
        if (off == null) say("[..] BTF 解析失败")
        else say("cred=" + off.credSize + " credUid=" + h(off.credUid.toLong()) + " credSecurity=" + h(off.credSecurity.toLong()) +
                " credUser=" + h(off.credUser.toLong()) + " taskCred=" + h(off.taskCred.toLong()) + " taskComm=" + h(off.taskComm.toLong()))
        b.btf?.let { t ->
            say("btf: cred.size=" + t.sizeOf("cred") + " cred.uid=" + t.memberOffset("cred", "uid") +
                " cred.fsuid=" + t.memberOffset("cred", "fsuid") + " cred.cap_effective=" + t.memberOffset("cred", "cap_effective") +
                " sk_buff.size=" + t.sizeOf("sk_buff") + " sk_buff.head=" + t.memberOffset("sk_buff", "head") +
                " sk_buff.data=" + t.memberOffset("sk_buff", "data") + " sk_buff.users=" + t.memberOffset("sk_buff", "users") +
                " uhid_device.size=" + t.sizeOf("uhid_device") + " uhid_device.worker=" + t.memberOffset("uhid_device", "worker") +
                " uhid_device.waitq=" + t.memberOffset("uhid_device", "waitq"))
        }

        // ---- 3. call sites（98260 用）----
        val cs = CallSiteFinder.find(b.image, b.syms, b.base)
        val csA = CallSiteFinder.find(a.image, a.syms, a.base)
        fun csf(c: CallSiteFinder.Result?): String =
            if (c == null) "null" else "timer=0x" + Integer.toHexString(c.timerOffset) +
                " cred=0x" + Integer.toHexString(c.credLow21) + " task=0x" + Integer.toHexString(c.taskLow21)
        say("---- callsites ----")
        say("boot_a: " + csf(csA))
        say("stock_b: " + csf(cs))

        // ---- 4. wacom profile ----
        val tpl = File("src/main/assets/payload/ek99491tracefs/ek99491tracefs-profile-6.6.json").readText()
        val built = WacomCalib.build(tpl, b.release, b.pageSize, b.image, b.base, b.syms, b.btf)
        say("---- wacom ----")
        say("derived=" + built.derived + " problems=" + built.problems.size + " notes=" + built.notes.size)
        built.problems.forEach { say("[!] " + it) }
        built.notes.forEach { say("[.] " + it) }
        File(outDir, b.release + ".json").writeText(built.json)

        // ---- 5. ko-syms（6.1 名集：沿用 g8ad5 那条 223 名）----
        val symsTpl = File("src/main/assets/payload/ek99491tracefs/ek99491tracefs_syms-6.1.157-android14-11-g8ad5c88ab453.txt").readText()
        val sym = WacomSyms.build(symsTpl, b.release, b.syms)
        say("---- ko-syms ----")
        say("rows=" + sym.symbols + " missing=" + sym.missing.size + " bytes=" + sym.text.length)
        if (sym.missing.isNotEmpty()) say("missing: " + sym.missing.take(20).joinToString(" "))
        File(outDir, "ko-syms-" + b.release + ".txt").writeText(sym.text)

        // ---- 6. ek53361 profile（模板 g19a495a97bff，只换七个字段）----
        val etpl = File("src/main/assets/payload/ek53361/profiles/ek53361-g19a495a97bff.profile").readText()
        val sb = anchors(b)
        val worker = sb["uhid_device_add_worker"]
        val selinux = sb["selinux_state"]
        val creds = sb["prepare_creds"]
        val skb = sb["sock_alloc_send_pskb"]
        val target = sb["core_pattern"]
        val sig = sb["sig_enforce"]
        say("---- ek53361 ----")
        for ((k, v) in sb) say("  " + k + " = " + h(v))
        if (worker == null || selinux == null || creds == null || skb == null || target == null) {
            say("[!!] 锚点缺失，profile 不生成")
        } else {
            val repl = linkedMapOf(
                "release" to b.release,
                "token" to (Ek53361Table.tokenOf(b.release) ?: "local"),
                "worker_cfi_link" to h(worker),
                "worker_cfi_link_alt" to "0x0",
                "selinux_link" to h(selinux),
                "cred_alloc_link" to h(creds + 0x20),
                "skbdata_link" to h(skb + 0x78),
                "target_link" to h(target + 0xf4),
                "sig_enforce_link" to h(sig),
            )
            val out = StringBuilder()
            out.append("# 9.525 generated: stock_boot_b.img（用户 m20926）离线解出，五处锚点按公式取得，未真机验证。\n")
            out.append("#   kernel 段 sha256 84de5b000c4ef936…（39,574,016 B），kallsyms ").append(b.numSyms).append(" 条，base=0x").append(java.lang.Long.toHexString(b.base)).append("\n")
            for (line in etpl.lineSequence()) {
                if (line.isBlank() || line.startsWith("#")) continue
                val k = line.substringBefore('=')
                out.append(k).append('=').append(repl[k] ?: line.substringAfter('=')).append('\n')
            }
            File(outDir, "ek53361-" + (Ek53361Table.tokenOf(b.release) ?: "local") + ".profile").writeText(out.toString())
            say("wrote profile, bytes=" + out.length)
        }

        File(outDir, "log.txt").writeText(log.toString())
        say("done -> " + outDir.path)
    }
}
