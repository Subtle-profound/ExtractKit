package com.extractkit.app

/** On-device port of tools/calibrate-97935.py: raw Image + embedded kallsyms/BTF -> exact-release profile. */
internal data class Ek97935Calibration(val ok: Boolean, val profile: String? = null, val values: Map<String,String> = emptyMap(), val reason: String? = null)

internal object Ek97935Calibrator {
    private fun hex(v: ULong): String = "0x" + v.toString(16)
    private fun le32(b: ByteArray, o: Int): UInt = (b[o].toUInt() and 0xffu) or ((b[o+1].toUInt() and 0xffu) shl 8) or ((b[o+2].toUInt() and 0xffu) shl 16) or ((b[o+3].toUInt() and 0xffu) shl 24)
    private fun token(release: String): String = Ek97935Profiles.token(release)
    private data class Bl(val ret: Int, val target: String)
    private fun scanFirstBl(code: ByteArray, text: ULong, syms: Map<String,ULong>, fnName: String, allowed: Set<String>): Bl? {
        val fn = syms[fnName] ?: return null
        if (fn < text) throw IllegalArgumentException("符号低于 _text：" + fnName)
        val off0 = (fn - text).toLong()
        if (off0 < 0 || off0 > code.size) throw IllegalArgumentException("符号不在镜像范围：" + fnName)
        val targets = allowed.filter { it in syms }.associateBy { syms.getValue(it) }
        for (off in 0 until 0x60 step 4) {
            val p = off0.toInt() + off
            if (p + 4 > code.size) break
            val w = le32(code, p)
            if ((w and 0xfc000000u) != 0x94000000u) continue
            var imm = (w and 0x03ffffffu).toInt()
            if (imm and 0x02000000 != 0) imm -= 0x04000000
            val target = (fn + off.toULong() + (imm * 4).toLong().toULong()) and 0xffffffffffffffffuL
            val name = targets[target] ?: continue
            return Bl(off + 4, name)
        }
        return null
    }
    private fun layout(btf: Btf, name: String): Pair<Int,Map<String,Int>> {
        val t = btf.types.firstOrNull { it.kind == 4 && it.name == name } ?: throw IllegalArgumentException("BTF 缺结构 " + name)
        return t.size to t.members.associate { it.name to it.byteOffset }
    }
    private fun anchorFor(k: String): String? = when(k) {
        "symbol.module_notify_list" -> "symbol.hist_field_const"
        "layout.hf.fn_num" -> "layout.hf.fn_ptr"
        "value.hf.fn_const" -> "value.hf.fn_is_pointer"
        else -> null
    }
    private fun render(base: String, updates: Map<String,String>): String {
        val lines = base.split('\n').let { if (it.isNotEmpty() && it.last().isEmpty()) it.dropLast(1) else it }
        require(lines.firstOrNull()?.startsWith("# SPDX") == true) { "97935 profile 模板缺 SPDX 头" }
        val header = mutableListOf(lines[0], "# CVE-2026-97935 runtime profile (ExtractKit adaptation; on-device boot calibration).", "# Derived from this boot Image + embedded kallsyms/BTF.", "# Manager/module settings belong to the shared finalizer, not this profile.", "#")
        val originalBody = lines.drop(1).dropWhile { it.startsWith("#") }
        val originalKeys = originalBody.mapNotNull { l -> l.trim().takeIf { it.isNotEmpty() && !it.startsWith("#") && it.contains('=') }?.substringBefore('=')?.trim() }.toSet()
        val out = mutableListOf<String>(); out.addAll(header); val seen = HashSet<String>(); val keys = HashSet<String>()
        for (l in originalBody) {
            val s = l.trim()
            if (s.isEmpty() || s.startsWith("#") || !s.contains('=')) { out.add(l); continue }
            val k = s.substringBefore('=').trim()
            if (!seen.add(k)) throw IllegalArgumentException("profile 键重复: " + k)
            keys.add(k); out.add(if (k in updates) k + "=" + updates.getValue(k) else l)
            val nk = anchorFor(k)
            if (nk != null && nk !in seen) {
                if (nk !in updates) throw IllegalArgumentException("锚点缺更新: " + nk)
                if (nk !in originalKeys) { seen.add(nk); keys.add(nk); out.add(nk + "=" + updates.getValue(nk)) }
            }
        }
        val missing = updates.keys - keys
        if (missing.isNotEmpty()) throw IllegalArgumentException("模板缺字段: " + missing.joinToString())
        return out.joinToString("\n", postfix="\n")
    }
    fun derive(release: String, image: ByteArray, btf: Btf, symbols: Map<String,Long>, pointerTemplate: String, numericTemplate: String): Ek97935Calibration = runCatching {
        require(release.isNotBlank() && release != "?") { "缺内核 release" }
        val sy = symbols.mapValues { it.value.toULong() }
        val required = listOf("hid_allocate_device","prepare_creds","named_triggers","selinux_state","module_notify_list","capable","module_sect_read","_text")
        required.firstOrNull { sy[it] == null }?.let { throw IllegalArgumentException("缺符号 " + it) }
        val text = sy.getValue("_text")
        val hid = scanFirstBl(image, text, sy, "hid_allocate_device", setOf("kmem_cache_alloc_trace","kmalloc_trace","__kmalloc_cache_noprof")) ?: throw IllegalArgumentException("找不到 HID 分配调用点")
        val credBl = scanFirstBl(image, text, sy, "prepare_creds", setOf("kmem_cache_alloc","kmem_cache_alloc_trace","kmem_cache_alloc_noprof"))
        val (hfSize,hfRaw) = layout(btf, "hist_field"); val (credSize,cred) = layout(btf, "cred"); val (_,fef) = layout(btf, "ftrace_event_field"); val (uhidSize,uhid) = layout(btf, "uhid_device"); val (hidSize,hidDev) = layout(btf, "hid_device"); val (htdSize,htd) = layout(btf, "hist_trigger_data")
        val wildcard = credBl == null
        val pointer = "fn_num" !in hfRaw
        if (!pointer && "fn_num" !in hfRaw) error("hist_field 既无 fn 也无 fn_num")
        val baseText = if (pointer) pointerTemplate else numericTemplate
        val baseMap = baseText.lines().mapNotNull { l -> val s=l.trim(); if(s.isEmpty()||s.startsWith("#")||!s.contains('=')) null else s.substringBefore('=').trim() to s.substringAfter('=').trim() }.toMap()
        val constFn: ULong; val fnNum: Int; val fnConst: Int
        if (pointer) {
            if ("fn" !in hfRaw) throw IllegalArgumentException("hist_field 缺 fn")
            constFn = sy["hist_field_const.cfi_jt"] ?: sy["hist_field_const"] ?: throw IllegalArgumentException("缺 hist_field_const")
            fnNum = 0; fnConst = 0
        } else { fnNum = hfRaw.getValue("fn_num"); constFn = 0uL; fnConst = 3 }
        fun member(n: String): Int = cred[n] ?: throw IllegalArgumentException("cred 缺成员 " + n)
        fun hf(n: String): Int = hfRaw[n] ?: throw IllegalArgumentException("hist_field 缺成员 " + n)
        fun fefCheck(k: String, m: String) { val old=baseMap["layout.fef."+k]; if(old!=null){ val oldv=if(old.startsWith("0x")) old.substring(2).toULong(16).toInt() else old.toInt(); val got=fef[m] ?: throw IllegalArgumentException("ftrace_event_field 缺成员 " + m); if(oldv!=got) throw IllegalArgumentException("ftrace_event_field 布局漂移: " + k) } }
        for((k,m) in listOf("name" to "name","type" to "type","filter_type" to "filter_type","offset" to "offset","size" to "size","is_signed" to "is_signed")) fefCheck(k,m)
        if (hfRaw["buckets"] != (if(pointer) 0x28 else 0x10)) throw IllegalArgumentException("hist_field.buckets 偏移漂移")
        if ((hfRaw["fn"] ?: 0x10) != 0x10) throw IllegalArgumentException("hist_field.fn 偏移漂移")
        if (htd["n_fields"] != 0xb8 || htd["map"] != 0xf0) throw IllegalArgumentException("hist_trigger_data 布局漂移")
        if (wildcard && !pointer) throw IllegalArgumentException("非 5.15 布局缺 cred 分配调用点")
        val tok = token(release)
        val reqMin = if(wildcard) hex(credSize.toULong()) else (baseMap["leak.cred_req_min"] ?: "0x80")
        val reqMax = if(wildcard) hex(credSize.toULong()) else (baseMap["leak.cred_req_max"] ?: "0x100")
        val u: Map<String,String> = linkedMapOf(
            "profile.name" to "ek97935_"+tok, "profile.kernel_release" to release, "profile.build" to "on-device-boot-calibration",
            "symbol.hid_alloc_site" to hex(sy.getValue("hid_allocate_device") + hid.ret.toULong()), "symbol.named_triggers" to hex(sy.getValue("named_triggers")), "symbol.selinux_state" to hex(sy.getValue("selinux_state")), "symbol.module_notify_list" to hex(sy.getValue("module_notify_list")), "symbol.hist_field_const" to hex(constFn),
            "leak.uhid_device_req" to hex(uhidSize.toULong()), "leak.hid_device_req" to hex(hidSize.toULong()),
            "leak.cred_site_low21" to hex(if(wildcard) 0uL else ((sy.getValue("prepare_creds") - text + credBl!!.ret.toULong()) and 0x1fffffuL)),
            "leak.cred_req_min" to reqMin, "leak.cred_req_max" to reqMax,
            "layout.h.size" to hex(htdSize.toULong()), "layout.hf.fn_ptr" to hex((hfRaw["fn"] ?: 0x10).toULong()), "layout.hf.fn_num" to hex(fnNum.toULong()), "layout.hf.size" to hex(hf("size").toULong()),
            "layout.hf.offset" to hex(hf("offset").toULong()), "layout.hf.is_signed" to hex(hf("is_signed").toULong()), "layout.hf.var_name" to hex(hf("var").toULong()), "layout.hf.constant" to hex(hf("constant").toULong()),
            "value.hf.fn_const" to fnConst.toString(), "value.hf.fn_is_pointer" to if(pointer) "1" else "0",
            "layout.cred.uid" to hex(member("uid").toULong()), "layout.cred.suid" to hex(member("suid").toULong()), "layout.cred.euid" to hex(member("euid").toULong()), "layout.cred.fsuid" to hex(member("fsuid").toULong()), "layout.cred.securebits" to hex(member("securebits").toULong()), "layout.cred.cap_prm" to hex(member("cap_permitted").toULong()), "layout.cred.cap_eff" to hex(member("cap_effective").toULong()), "layout.cred.cap_bset" to hex(member("cap_bset").toULong())
        ).mapValues { it.value.toString() }
        Ek97935Calibration(true, render(baseText, u), u)
    }.getOrElse { Ek97935Calibration(false, reason = it.message ?: it.javaClass.simpleName) }
}
