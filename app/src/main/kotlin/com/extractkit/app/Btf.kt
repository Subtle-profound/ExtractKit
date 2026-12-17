package com.extractkit.app

/**
 * 最小 BTF 读取器（Kotlin 版）。
 *
 * 与 tools/gen-config.py 里那份 Python 实现一一对应：同样的 kind 变长规则、
 * 同样的 BFS 成员查找（真实内核里 k_itimer.it 是匿名 union，必须下探）。
 * 数据源是设备上的 /sys/kernel/btf/vmlinux，不用 PC。
 */
class Btf private constructor(private val raw: ByteArray) {

    data class Member(val name: String, val typeId: Int, val byteOffset: Int)

    data class Type(
        val id: Int,
        val name: String,
        val kind: Int,
        val size: Int,
        val members: List<Member>,
    )

    val types = ArrayList<Type>()

    companion object {
        private const val MAGIC = 0xEB9F

        fun parse(raw: ByteArray): Btf {
            val btf = Btf(raw)
            btf.read()
            return btf
        }

        private fun u16(b: ByteArray, o: Int): Int =
            (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)

        private fun u32(b: ByteArray, o: Int): Int =
            (b[o].toInt() and 0xFF) or
                ((b[o + 1].toInt() and 0xFF) shl 8) or
                ((b[o + 2].toInt() and 0xFF) shl 16) or
                ((b[o + 3].toInt() and 0xFF) shl 24)
    }

    private fun read() {
        // 与 analysis/symtool.py:parse_btf 同口径：头、区段、每条记录与字符串都严格校验。
        require(raw.size >= 24) { "BTF 太小" }
        require(u16(raw, 0) == MAGIC) { "不是 BTF（magic=${u16(raw, 0)}）" }
        val ver = raw[2].toInt() and 0xFF
        val hdrLen = u32(raw, 4).toLong() and 0xFFFFFFFFL
        val typeOff = u32(raw, 8).toLong() and 0xFFFFFFFFL
        val typeLen = u32(raw, 12).toLong() and 0xFFFFFFFFL
        val strOff = u32(raw, 16).toLong() and 0xFFFFFFFFL
        val strLen = u32(raw, 20).toLong() and 0xFFFFFFFFL
        val total = hdrLen + strOff + strLen
        require(ver == 1 && hdrLen == 24L) { "BTF 版本或头长不支持（ver=$ver hdr_len=$hdrLen）" }
        require(total <= raw.size.toLong()) { "BTF 总长越界（total=$total size=${raw.size}）" }
        require(typeLen > 0 && strLen > 0) { "BTF 类型区或字符串区为空" }
        val typesStart = hdrLen + typeOff
        val typesEnd = typesStart + typeLen
        val strStart = hdrLen + strOff
        require(typesEnd <= total && hdrLen <= typesStart && typesStart <= typesEnd && typesEnd <= strStart) {
            "BTF 区段重叠或越界（tbase=$typesStart tend=$typesEnd sbase=$strStart total=$total）"
        }

        fun name(off: Long): String {
            if (off == 0L) return ""
            require(off < strLen) { "BTF 字符串偏移越界：$off/$strLen" }
            val start = (strStart + off).toInt()
            val endLimit = (strStart + strLen).toInt()
            var end = start
            while (end < endLimit && raw[end] != 0.toByte()) end++
            require(end < endLimit) { "BTF 字符串未终止：offset=$off" }
            return String(raw, start, end - start, Charsets.UTF_8)
        }

        var off = typesStart
        var id = 1
        val result = ArrayList<Type>()
        while (off < typesEnd) {
            require(off + 12 <= typesEnd) { "BTF 类型记录截断：off=$off" }
            val o = off.toInt()
            val nameOff = u32(raw, o).toLong() and 0xFFFFFFFFL
            val info = u32(raw, o + 4).toLong() and 0xFFFFFFFFL
            val sizeOrType = u32(raw, o + 8)
            val kind = ((info ushr 24) and 31L).toInt()
            val vlen = (info and 0xFFFFL).toInt()
            val kflag = ((info ushr 31) and 1L).toInt()
            val typeName = name(nameOff)
            val base = off + 12

            val members = ArrayList<Member>()
            when (kind) {
                4, 5 -> {                       // struct / union
                    require(base + vlen.toLong() * 12 <= typesEnd) { "BTF 聚合成员区截断：kind=$kind vlen=$vlen" }
                    for (m in 0 until vlen) {
                        val mo = (u32(raw, base.toInt() + m * 12).toLong() and 0xFFFFFFFFL)
                        val mt = u32(raw, base.toInt() + m * 12 + 4)
                        val mof = u32(raw, base.toInt() + m * 12 + 8)
                        val bitOff = if (kflag == 1) mof and 0xFFFFFF else mof
                        members.add(Member(name(mo), mt, bitOff / 8))
                    }
                    off = base + vlen.toLong() * 12
                }
                6, 13 -> off = base + vlen.toLong() * 8   // enum / func_proto
                15, 19 -> off = base + vlen.toLong() * 12 // datasec / enum64
                1, 14, 17 -> off = base + 4              // int / var / decl_tag
                3 -> off = base + 12                     // array
                0, 2, 7, 8, 9, 10, 11, 12, 16, 18 -> off = base // void/fwd/typedef/限定符/func/float/...
                else -> throw IllegalArgumentException("BTF 未知 kind=$kind（off=$o）")
            }
            require(off <= typesEnd) { "BTF 类型记录越界：kind=$kind off=$off tend=$typesEnd" }
            result.add(Type(id, typeName, kind, sizeOrType, members))
            id++
        }
        require(off == typesEnd) { "BTF 类型区长度不一致：off=$off tend=$typesEnd" }
        types.addAll(result)
    }

    /** id 是 1 起连续分配的，直接按下标取，别线性扫（vmlinux 有十万级类型）。 */
    private fun typeById(id: Int): Type? = types.getOrNull(id - 1)

    fun struct(name: String): Type? =
        types.firstOrNull { (it.kind == 4 || it.kind == 5) && it.name == name }

    /**
     * 按名字取成员字节偏移。BFS 逐层下探（最浅命中优先），
     * 这样 k_itimer → it(匿名 union) → cpu → node 能取到 0x78。
     */
    fun memberOffset(structName: String, member: String): Int? {
        val root = struct(structName) ?: return null
        var frontier = listOf(root.id to 0)
        val seen = HashSet<Int>()
        repeat(6) {
            val next = ArrayList<Pair<Int, Int>>()
            for ((tid, base) in frontier) {
                if (!seen.add(tid)) continue
                val t = typeById(tid) ?: continue
                if (t.kind != 4 && t.kind != 5) continue
                for (m in t.members) {
                    val off = base + m.byteOffset
                    if (m.name == member) return off
                    next.add(m.typeId to off)
                }
            }
            frontier = next
            if (frontier.isEmpty()) return null
        }
        return null
    }

    fun sizeOf(structName: String): Int? = struct(structName)?.size

    // ---- 9.419：给「按类型找成员」用的公开入口 -------------------------------
    // 标定器要重算 uhid_device 的几何（waitq / outq / work_struct.func），
    // 只能靠类型而不是靠名字：内核里那些成员名字在 6.6→6.12 之间改过。

    fun type(id: Int): Type? = typeById(id)

    /** 去掉 typedef / const / volatile / restrict / type_tag 这几层壳。 */
    fun strip(id: Int): Type? {
        var t = typeById(id) ?: return null
        var n = 0
        while (n++ < 8) {
            val k = t.kind
            val next = if (k == 8 || k == 9 || k == 10 || k == 11 || k == 18) typeById(t.size) else null
            if (next == null) return t
            t = next
        }
        return t
    }

    fun kindName(kind: Int): String = when (kind) {
        1 -> "int"
        2 -> "ptr"
        3 -> "array"
        4 -> "struct"
        5 -> "union"
        6 -> "enum"
        7 -> "fwd"
        8 -> "typedef"
        12 -> "func"
        13 -> "func_proto"
        14 -> "var"
        16 -> "float"
        19 -> "enum64"
        else -> "kind" + kind
    }

    /** 成员的「类型读数」：struct:uhid_event / ptr->struct:uhid_event / int 这类，人眼可核。 */
    fun describe(id: Int): String {
        val t = strip(id) ?: return "?"
        val head = kindName(t.kind) + (if (t.name.isEmpty()) "" else ":" + t.name)
        if (t.kind != 2) return head
        val p = strip(t.size) ?: return head
        return head + "->" + kindName(p.kind) + (if (p.name.isEmpty()) "" else ":" + p.name)
    }

    /** strip 之后再解一层指针/数组，拿到「指向的那个结构体」的名字。 */
    fun pointedName(id: Int): String {
        val t = strip(id) ?: return ""
        if (t.kind == 2) return strip(t.size)?.name ?: ""
        return ""
    }
}
