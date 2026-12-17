package com.extractkit.app

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 从 arm64 kernel Image 里还原 kallsyms（Kotlin 版，算法与 tools/find-kallsyms.py 一致）。
 *
 * 支持两种布局：
 *
 * **A. 6.4+（新）**
 *   num_syms u32 | names | markers | token_table | token_index | offsets | relative_base u64
 *
 * **B. 6.1 / 5.15（旧）**
 *   offsets | relative_base | num_syms | pad | names | markers | … | token_table | token_index
 *   注意两点差异：offsets 在 names 之前；token_table 不紧跟 markers（中间夹着别的东西），
 *   只能靠"256 个可打印串 + token_index 逐项对得上"来定位。
 *
 * **C. 4.19 / 5.4 vendor（无 relative base）**
 *   addresses u64[] | num_syms u32 | names | markers | token_table | token_index
 *   地址是绝对值，不走 offsets+base 的加减；判据是整表为非降序内核 VA、首项页对齐、
 *   且首项必须落在 `_text` 那个符号上。
 *
 * 锚点统一用 markers（从 0 起、步长稳定的升序 u32 数组）。
 *
 * 真实镜像验证：
 *   - 6.6.118-android15-8-g554929766a0d：111075 个符号，与源码常量逐位一致
 *   - 6.1.157-android14-11-g19a495a97bff：106614 个符号，
 *     `_text` = base+0、`posix_cpu_timer_del` = base+0x88c948（与固件 JSON 一致）
 */
object KallsymsFinder {

    data class Result(
        val symbols: Map<String, Long>,
        val numSyms: Int,
        val relativeBase: Long,
        val markersOffset: Int,
        /** Names resolving to more than one distinct address in the original table. */
        val ambiguousNames: Set<String> = emptySet(),
    )

    private const val MIN_MARKERS = 128
    private const val MAX_MARKERS = 4096
    private const val STEP_MIN = 32
    private const val STEP_MAX = 20000
    private const val NAME_WINDOW = 8 * 1024 * 1024
    private const val TOKEN_SCAN_WINDOW = 4 * 1024 * 1024
    private val IDENT = Regex("^[A-Za-z_.$][A-Za-z0-9_.$]*$")

    private data class TokenTable(val tokens: Array<ByteArray>, val end: Int, val starts: IntArray)

    /** 现代布局的额外验收分：mono/badNames/_text 与 symtool 打印的指标一致。 */
    private class BuildStats {
        var decoded = 0
        var mono = 0
        var badNames = 0
        var lastAddr: Long? = null
        var textAddr: Long? = null
        var stextAddr: Long? = null
    }

    private data class WalkResult(
        val count: Int,
        val positions: IntArray,
        val badRecords: Int = 0,
    )

    private fun align(v: Int, a: Int) = (v + a - 1) and (a - 1).inv()

    fun find(image: ByteArray, onProgress: (String) -> Unit = {}): Result? {
        val buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        onProgress("扫描 markers…")
        val markerCandidates = findMarkers(buf, image.size)
        if (markerCandidates.isEmpty()) return null
        onProgress("markers 候选 ${markerCandidates.size} 组")

        for ((markersOff, mCount) in markerCandidates) {
            val markers = IntArray(mCount) { buf.getInt(markersOff + 4 * it) }

            // A. 6.4+ 布局
            modernLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
            // B. 旧布局（offsets/base 在 names 前，token 表要扫描定位）
            onProgress("新布局不匹配，尝试旧布局（6.1/5.15）…")
            legacyLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
            // C. 绝对地址表（4.19 / 5.4 vendor，没有 BASE_RELATIVE）
            absoluteLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
            // D. offsets | base | names | markers（base 在 offsets 之后，没有 num_syms）
            afterBaseLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
        }
        return null
    }

    // ------------------------------------------------------------ 布局 A（6.4+）

    private fun modernLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size
        val tableOff = align(markersOff + 4 * mCount, 8)
        val parsed = parseTokens(image, tableOff) ?: return null
        val tokens = parsed.tokens
        val tableEnd = parsed.end

        val tiOff = findTokenIndex(buf, tableEnd, parsed.starts) ?: return null
        val offsetsOff = align(tiOff + 512, 4)

        val namesStart = findNamesStart(image, tokens, markersOff, markers[1], markers[markers.size - 1]) { s ->
            val w = walkNames(buf, s, markersOff, mCount, strictTail = true)
            w.count > 0 && w.badRecords == 0 && markersMatch(w.positions, markers)
        } ?: run {
            onProgress("新布局：没找到 names 起点")
            return null
        }

        onProgress("解码符号表…")
        val walked = walkNames(buf, namesStart, markersOff, mCount, strictTail = true)
        val count = walked.count
        if (count <= 0 || walked.badRecords != 0 || walked.positions.size < mCount) return null
        if (!markersMatch(walked.positions, markers)) return null

        val baseOff = align(offsetsOff + 4 * count, 8)
        if (baseOff + 8 > image.size) return null
        val base = buf.getLong(baseOff)
        if (!plausibleBase(base)) return null

        val ambiguous = HashSet<String>()
        val stats = BuildStats()
        val symbols = buildSymbols(buf, image, tokens, namesStart, count, offsetsOff, base, ambiguous, stats)
        if (symbols.isEmpty()) return null
        if (!modernScoresOk(stats, base)) {
            onProgress("新布局：验收分不过（_text=${stats.textAddr}，mono=${stats.mono}/${stats.decoded - 1}，bad=${stats.badNames}）")
            return null
        }
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（新布局）")
        return Result(symbols, count, base, markersOff, ambiguous)
    }

    // ------------------------------------------------------- 布局 B（6.1/5.15）

    private fun legacyLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size

        // 1) token 表：从 markers 之后扫描，用 token_index 逐项校验
        onProgress("旧布局：扫描 token 表（从 0x${(markersOff + 4 * mCount).toString(16)} 起）")
        val tokens = scanTokenTable(buf, image, markersOff + 4 * mCount) ?: run {
            onProgress("旧布局：没找到 token 表")
            return null
        }
        // 2) names 起点：走 256 条要正好等于 markers[1]
        val namesStart = findNamesStart(image, tokens, markersOff, markers[1], markers[markers.size - 1]) { s ->
            val w = walkNames(buf, s, markersOff, mCount)
            w.count > 0 && markersMatch(w.positions, markers)
        } ?: run {
            onProgress("旧布局：没找到 names 起点")
            return null
        }
        onProgress("旧布局：names @ 0x${namesStart.toString(16)}")

        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.count
        if (count <= 0) { onProgress("旧布局：names 走不通"); return null }
        if (!markersMatch(walked.positions, markers)) {
            onProgress("旧布局：markers 对不上（count=$count）")
            return null
        }

        // 3) offsets 数组 + relative_base：在 names 之前回溯定位
        //    判据：base 是 4 KiB 对齐的内核 VA，且 base - 4*count 处 offsets[0] == 0
        //    （符号 0 就是 _text，偏移必为 0），再抽样检查单调性
        onProgress("旧布局：回溯定位 offsets/base…")
        val located = findOffsetsAndBase(buf, namesStart, count) ?: run {
            onProgress("旧布局：没找到 offsets/base")
            return null
        }
        val (offsetsOff, base) = located

        val ambiguous = HashSet<String>()
        val symbols = buildSymbols(buf, image, tokens, namesStart, count, offsetsOff, base, ambiguous)
        if (symbols.isEmpty()) return null
        if (!sanityOk(symbols, base)) {
            onProgress("旧布局：_text 与 base 对不上")
            return null
        }
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（旧布局）")
        return Result(symbols, count, base, markersOff, ambiguous)
    }

    // ----------------------------------------------- 布局 C（4.19/5.4 绝对地址表）

    /**
     * 老 vendor 内核（没开 CONFIG_KALLSYMS_BASE_RELATIVE）的 kallsyms_addresses 是
     * 一串 u64 绝对地址。结构位置比 A/B 更靠前：addresses | num_syms | names | markers | …
     * 所以只看名字表（markers 反推）与地址表这两段，不再需要 offsets/base。
     */
    private fun absoluteLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size
        val tokens = scanTokenTable(buf, image, markersOff + 4 * mCount) ?: run {
            onProgress("绝对表：没找到 token 表")
            return null
        }
        val namesStart = findNamesStart(image, tokens, markersOff, markers[1], markers[markers.size - 1]) { s ->
            val w = walkNames(buf, s, markersOff, mCount)
            w.count > 0 && markersMatch(w.positions, markers)
        } ?: run {
            onProgress("绝对表：没找到 names 起点")
            return null
        }
        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.count
        if (count <= 0) { onProgress("绝对表：names 走不通"); return null }
        if (!markersMatch(walked.positions, markers)) {
            onProgress("绝对表：markers 对不上（count=$count）")
            return null
        }
        val addrOff = findAbsoluteTable(buf, namesStart, count) ?: run {
            onProgress("绝对表：没找到 addresses")
            return null
        }
        val ambiguous = HashSet<String>()
        val symbols = buildSymbolsAbs(buf, image, tokens, namesStart, count, addrOff, ambiguous)
        if (symbols.isEmpty()) return null
        val base = buf.getLong(addrOff)
        if (!sanityOk(symbols, base)) {
            onProgress("绝对表：_text 与首项地址对不上")
            return null
        }
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（绝对地址表）")
        return Result(symbols, count, base, markersOff, ambiguous)
    }

    // ------------------------------------- 布局 D（offsets|base 在 names 前，无 num_syms）

    /**
     * 2026-12-05（boot (8).img，6.1.157-android14-11-maybe-dirty）实测的第四种排布：
     *
     *   offsets u32[count] | pad | relative_base u64 | names | markers | … | token_table | token_index
     *
     * 与 B 的区别：base 在 offsets **之后**（B 是 base 紧贴 offsets 尾部、num_syms 在 base 之后），
     * 且这份镜像里 offsets 尾到 base 之间还有 128 B 别的数据，所以 B 的
     * `oo = off - 4*count - delta`（delta ≤ 64）永远落不到 offsets[0]。
     *
     * 定位方式：names 起点已由 findNamesStart 定死（markers[1] 强校验），
     * 于是 base 只可能在 namesStart 之前 2 KB 内；对每个候选 base 再往前扫 2 KB 找 offsets[0]==0。
     */
    private fun afterBaseLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size
        val tokens = scanTokenTable(buf, image, markersOff + 4 * mCount) ?: run {
            onProgress("D 布局：没找到 token 表")
            return null
        }
        val namesStart = findNamesStart(image, tokens, markersOff, markers[1], markers[markers.size - 1]) { s ->
            val w = walkNames(buf, s, markersOff, mCount)
            w.count > 0 && markersMatch(w.positions, markers)
        } ?: run {
            onProgress("D 布局：没找到 names 起点")
            return null
        }
        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.count
        if (count <= 0) { onProgress("D 布局：names 走不通"); return null }
        if (!markersMatch(walked.positions, markers)) { onProgress("D 布局：markers 对不上"); return null }

        for (pad in 0..2048 step 8) {
            val baseOff = namesStart - 8 - pad
            if (baseOff < 8) break
            val base = buf.getLong(baseOff)
            if (!plausibleBase(base)) continue
            for (delta in 0..2048 step 4) {
                val oo = baseOff - 4 * count - delta
                if (oo < 0) break
                if (buf.getInt(oo) != 0) continue
                if (!looksMonotonic(buf, oo, count)) continue
                val last = buf.getInt(oo + 4 * (count - 1)).toLong() and 0xFFFFFFFFL
                if (last !in 0x1000..0x4000_0000L) continue
                val ambiguous = HashSet<String>()
                val symbols = buildSymbols(buf, image, tokens, namesStart, count, oo, base, ambiguous)
                if (symbols.isEmpty()) continue
                if (!sanityOk(symbols, base)) continue
                onProgress("符号 ${symbols.size} 个，base=${hex(base)}（D 布局）")
                return Result(symbols, count, base, markersOff, ambiguous)
            }
        }
        onProgress("D 布局：没找到 offsets/base")
        return null
    }

    /**
     * 在 names 之前找 addresses 数组：num_syms 紧跟在数组尾部（4 字节），
     * 所以起点只可能在 namesStart - 8*count - 0..64 之间。整表必须非降序内核 VA。
     */
    private fun findAbsoluteTable(buf: ByteBuffer, namesStart: Int, count: Int): Int? {
        for (delta in 0..64 step 4) {
            val off = namesStart - 8 * count - delta
            if (off < 8) continue
            val first = buf.getLong(off)
            if (!plausibleAddr(first) || (first and 0xFFF) != 0L) continue
            if (!looksAscendingAbs(buf, off, count)) continue
            val last = buf.getLong(off + 8 * (count - 1))
            if (!plausibleAddr(last)) continue
            return off
        }
        return null
    }

    private fun looksAscendingAbs(buf: ByteBuffer, off: Int, count: Int): Boolean {
        if (count < 16) return false
        val step = maxOf(1, count / 64)
        var prev = buf.getLong(off)
        if (!plausibleAddr(prev)) return false
        var i = step
        while (i < count) {
            val v = buf.getLong(off + 8 * i)
            if (!plausibleAddr(v) || v < prev) return false
            prev = v
            i += step
        }
        return true
    }

    /**
     * 内核 VA 必须落在高 16 位全 1 的半区（0xFFFF_0000_0000_0000 起，上界 2^64）。
     * 这里旧实现写成 "u < 0x1000000000000uL"（2^48），与下界交集为空，
     * 导致 absoluteLayout 的地址表校验恒失败（老内核无 relative_base 的布局永远解不出）。
     */
    internal fun plausibleAddr(v: Long): Boolean {
        val u = v.toULong()
        return u >= 0xFFFF000000000000uL
    }

    private fun buildSymbolsAbs(
        buf: ByteBuffer,
        image: ByteArray,
        tokens: Array<ByteArray>,
        namesStart: Int,
        count: Int,
        addrOff: Int,
        ambiguous: MutableSet<String>,
    ): Map<String, Long> {
        val symbols = HashMap<String, Long>(count * 2)
        var q = namesStart
        for (i in 0 until count) {
            val hdr = readRecordHeader(image, q)
            val len = hdr.second
            if (len <= 0 || hdr.first + len > image.size) break
            q = hdr.first
            val raw = ByteArray(len)
            System.arraycopy(image, q, raw, 0, len)
            q += len
            val name = decodeName(tokens, raw)
            if (name.length >= 2) {
                val key = name.substring(1)
                val addr = buf.getLong(addrOff + 8 * i)
                val prev = symbols.putIfAbsent(key, addr)
                if (prev != null && prev != addr) ambiguous.add(key)
            }
        }
        return symbols
    }

    /** 在 markers 之后窗口内找 token 表：256 个可打印 NUL 串，且后面的 u16[256] 与各项起点一致。 */
    private fun scanTokenTable(buf: ByteBuffer, image: ByteArray, from: Int): Array<ByteArray>? {
        val end = minOf(from + TOKEN_SCAN_WINDOW, image.size - 1024)
        var p = maxOf(0, from)
        while (p < end) {
            val parsed = parseTokens(image, p)
            if (parsed != null) {
                val tokens = parsed.tokens
                val tableEnd = parsed.end
                // token_index 可能带 0..6 字节对齐
                for (delta in 0..32) {
                    val ti = tableEnd + delta
                    if (ti + 512 > image.size) continue
                    if (buf.getShort(ti) != 0.toShort()) continue
                    var ok = true
                    var prev = -1
                    for (i in 0 until 256) {
                        val v = buf.getShort(ti + 2 * i).toInt() and 0xFFFF
                        if (v < prev) { ok = false; break }
                        prev = v
                    }
                    // 旧布局沿用历史 250/256 容忍度；现代布局的 findTokenIndex 必须 256 项全等。
                    if (ok) {
                        var startsOk = 0
                        for (i in 0 until 256) {
                            val v = buf.getShort(ti + 2 * i).toInt() and 0xFFFF
                            if (v == parsed.starts[i]) startsOk++
                        }
                        if (startsOk >= 250) return tokens
                    }
                }
            }
            p++
        }
        return null
    }

    /**
     * 在 names 之前回溯找 `kallsyms_offsets` + `kallsyms_relative_base`。
     * 不同厂商内核里这两段和 names 之间的距离不一样（6.6.89 上中间还夹了 300 KB 别的数据），
     * 所以只能靠结构特征定位：base 是页对齐内核 VA、offsets[0] == 0、整体单调。
     */
    private fun findOffsetsAndBase(
        buf: ByteBuffer,
        namesStart: Int,
        count: Int,
    ): Pair<Int, Long>? {
        val span = minOf(namesStart, 24 * 1024 * 1024)
        var off = namesStart - 8
        val limit = namesStart - span
        var checked = 0
        while (off >= limit && off >= 8) {
            val base = buf.getLong(off)
            if (plausibleBase(base)) {
                checked++
                // 老内核的 offsets 数组末尾和 relative_base 之间可能有 0~64 B 填充，
                // 所以不要假设正好紧贴，往前后各试几档。
                for (delta in 0..64 step 4) {
                    val oo = off - 4 * count - delta
                    if (oo < 0) break
                    if (buf.getInt(oo) != 0) continue
                    if (!looksMonotonic(buf, oo, count)) continue
                    val last = buf.getInt(oo + 4 * (count - 1)).toLong() and 0xFFFFFFFFL
                    if (last in 0x1000..0x4000_0000L) return oo to base
                }
            }
            off -= 8
        }
        return null
    }

    /** 抽样检查 offsets 升序（允许末尾出现负偏移）。 */
    private fun looksMonotonic(buf: ByteBuffer, off: Int, count: Int): Boolean {
        if (count < 16) return false
        val step = maxOf(1, count / 64)
        var prev = buf.getInt(off)
        var i = step
        while (i < count) {
            val v = buf.getInt(off + 4 * i)
            if (v < prev) return false
            prev = v
            i += step
        }
        return true
    }

    private fun markersMatch(positions: IntArray, markers: IntArray): Boolean {
        if (positions.size < markers.size) return false
        for (i in 0 until markers.size) if (positions[i] != markers[i]) return false
        return true
    }

    private fun plausibleBase(base: Long): Boolean {
        val u = base.toULong()
        return u >= 0xFFFFFF8000000000uL && (base and 0xFFF) == 0L
    }

    /** 结构自检：_text 应等于 base（旧布局）或至少落在 base 附近；缺失即拒绝。 */
    private fun sanityOk(symbols: Map<String, Long>, base: Long): Boolean {
        val text = symbols["_text"] ?: symbols["_stext"] ?: return false
        return textNearBase(text, base)
    }

    private fun textNearBase(text: Long, base: Long): Boolean =
        text == base || (text - base) in 0..0x200000

    /** 现代布局验收：与 symtool 打印的 mono/bad names 一致，并要求 _text/_stext 真实存在。 */
    private fun modernScoresOk(stats: BuildStats, base: Long): Boolean {
        if (stats.decoded < 2) return false
        if (stats.badNames != 0) return false
        val comparisons = stats.decoded - 1
        if (stats.mono.toLong() * 10 < comparisons.toLong() * 9) return false
        // 两个锚点都必须在，且都落在 base 附近；只活一个（如替换 '_' token 后只剩 _stext）不放行。
        val text = stats.textAddr ?: return false
        val stext = stats.stextAddr ?: return false
        return textNearBase(text, base) && textNearBase(stext, base)
    }

    private fun buildSymbols(
        buf: ByteBuffer,
        image: ByteArray,
        tokens: Array<ByteArray>,
        namesStart: Int,
        count: Int,
        offsetsOff: Int,
        base: Long,
        ambiguous: MutableSet<String>,
        stats: BuildStats? = null,
    ): Map<String, Long> {
        val symbols = HashMap<String, Long>(count * 2)
        var q = namesStart
        for (i in 0 until count) {
            val hdr = readRecordHeader(image, q)
            val len = hdr.second
            if (len <= 0 || hdr.first + len > image.size) break
            q = hdr.first
            val raw = ByteArray(len)
            System.arraycopy(image, q, raw, 0, len)
            q += len
            val full = decodeName(tokens, raw)
            val key = if (full.length >= 2) full.substring(1) else ""
            if (key.isNotEmpty()) {
                val off = buf.getInt(offsetsOff + 4 * i)
                val uoff = off.toUInt().toLong()
                val addr = if (uoff >= 0x80000000L) base - (0x100000000L - uoff) else base + uoff
                if (stats != null) {
                    stats.decoded++
                    if (!IDENT.matches(key)) stats.badNames++
                    val prevAddr = stats.lastAddr
                    if (prevAddr != null && addr >= prevAddr) stats.mono++
                    stats.lastAddr = addr
                    if (key == "_text" && stats.textAddr == null) stats.textAddr = addr
                    if (key == "_stext" && stats.stextAddr == null) stats.stextAddr = addr
                }
                val prev = symbols.putIfAbsent(key, addr)
                if (prev != null && prev != addr) ambiguous.add(key)
            }
        }
        return symbols
    }

    // ---------------------------------------------------------------- 各阶段

    private fun findMarkers(buf: ByteBuffer, size: Int): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>()
        var o = 0
        while (o + 8 <= size) {
            if (buf.getInt(o) == 0 && buf.getInt(o + 4) > STEP_MIN) {
                var run = 1
                var prev = 0
                var p = o + 4
                while (p + 4 <= size && run < MAX_MARKERS) {
                    val v = buf.getInt(p)
                    val d = v - prev
                    if (d <= STEP_MIN || d > STEP_MAX) break
                    run++
                    prev = v
                    p += 4
                }
                if (run >= MIN_MARKERS) {
                    out.add(o to run)
                    o = p
                    continue
                }
            }
            o += 4
        }
        return out
    }

    /** 256 个 NUL 结尾的可打印 token；返回 tokens、结束位置与每个 token 的真实起点。 */
    private fun parseTokens(img: ByteArray, start: Int): TokenTable? {
        if (start <= 0 || start >= img.size) return null
        val tokens = Array(256) { ByteArray(0) }
        val starts = IntArray(256)
        var p = start
        for (i in 0 until 256) {
            starts[i] = p - start
            var q = p
            val limit = minOf(p + 512, img.size)
            while (q < limit && img[q] != 0.toByte()) q++
            if (q >= limit) return null
            val tok = img.copyOfRange(p, q)
            for (b in tok) {
                val c = b.toInt() and 0xFF
                if (c < 0x20 || c > 0x7E) return null
            }
            tokens[i] = tok
            p = q + 1
        }
        return TokenTable(tokens, p, starts)
    }

    private fun findTokenIndex(buf: ByteBuffer, tableEnd: Int, starts: IntArray): Int? {
        if (starts.size != 256) return null
        for (delta in 0..32) {
            val cand = tableEnd + delta
            if (cand + 512 > buf.capacity()) continue
            if (buf.getShort(cand) != 0.toShort()) continue
            var prev = 0
            var ok = true
            for (i in 0 until 256) {
                val v = buf.getShort(cand + 2 * i).toInt() and 0xFFFF
                // 不只是“看着递增”：256 项必须与 parseTokens 的真实 token 起点逐项全等。
                if (v != starts[i] || v > 8192 || (i > 0 && v <= prev)) { ok = false; break }
                prev = v
            }
            if (ok) return cand
        }
        return null
    }

    /**
     * names 起点：窗口里找「第一条记录解出来像标识符」，再从该点走 256 条，
     * 位置必须正好等于 markers[1]（markers 记的是记录起点）。
     */
    /**
     * 在 markers 前 8 MB 窗口里找 names 起点。
     *
     * 判据「走 256 条正好等于 markers[1]」**不唯一**：6.1.157-android14-11-maybe-dirty
     * 上同时有 0x1340608 与 0x1351a50 两个候选都能过（前者是别处的字符串表，纯属
     * 长度前缀巧合），必须再叠一层 [validate]（走完整张表 + markers 全量比对）才能定案。
     */
    private fun findNamesStart(
        img: ByteArray,
        tokens: Array<ByteArray>,
        markersOff: Int,
        marker1: Int,
        markerLast: Int,
        validate: ((Int) -> Boolean)? = null,
    ): Int? {
        // markers[last] is the byte offset of the last name record; names start at
        // markersOff - markers[last] (exact when no tail padding). 256KB slack.
        // Cuts the brute-force window from 8MB to ~2.4MB on a 100MB boot (ANR fix).
        val namesUpper = markersOff - markerLast
        var p = maxOf(0, namesUpper - 256 * 1024)
        while (p < markersOff) {
            val hdr = readRecordHeader(img, p)
            val len = hdr.second
            val nameAt = hdr.first
            if (len in 1..64 && nameAt + len <= markersOff) {
                // cheap filter first: walk 256 records without decoding names (was 21s ANR on a 100MB boot)
                var q = p
                var ok = true
                for (i in 0 until 256) {
                    val h = readRecordHeader(img, q)
                    if (h.second !in 1..512 || h.first + h.second > img.size) { ok = false; break }
                    q = h.first + h.second
                }
                if (ok && q - p == marker1) {
                    val name = decodeName(tokens, img.copyOfRange(nameAt, nameAt + len))
                    if (name.length >= 2 && IDENT.matches(name.substring(1))) {
                        if (validate == null || validate(p)) return p
                    }
                }
            }
            p++
        }
        return null
    }

    /** 返回记录数、每第 256 条记录的起始偏移与坏记录数；现代布局逐条严格记录，旧布局保持原容忍度。 */
    private fun walkNames(buf: ByteBuffer, start: Int, markersOff: Int, mCount: Int, strictTail: Boolean = false): WalkResult {
        val positions = IntArray(mCount) { -1 }
        if (start < 0 || start >= markersOff || markersOff > buf.capacity()) return WalkResult(-1, positions, 1)
        var q = start
        var count = 0
        var bad = 0
        while (q < markersOff && q + 2 < buf.capacity()) {
            val hdr = readRecordHeader(buf, q)
            val len = hdr.second
            if (len !in 1..512) {
                if (!strictTail) {
                    // 旧布局原行为：末尾允许 ≤8 字节对齐填充（6.6.89 上是 5 字节）。
                    if (markersOff - q <= 8) break
                    return WalkResult(-1, positions, 1)
                }
                // symtool 现代 walk：读完长度头后，余 ≤8 字节才算对齐填充；否则是坏记录。
                if (markersOff - hdr.first <= 8) break
                bad++
                break
            }
            if (count % 256 == 0 && count / 256 < mCount) positions[count / 256] = q - start
            q = hdr.first + len
            count++
        }
        return WalkResult(count, positions, bad)
    }

    /** 记录头：byte len，若最高位则再读一字节拼成 14 位长度。返回 (名字起点, 长度)。 */
    private fun readRecordHeader(buf: ByteBuffer, q: Int): Pair<Int, Int> {
        var pos = q
        var len = buf.get(pos).toInt() and 0xFF
        pos++
        if (len and 0x80 != 0) {
            len = (len and 0x7F) or ((buf.get(pos).toInt() and 0xFF) shl 7)
            pos++
        }
        return pos to len
    }

    private fun readRecordHeader(img: ByteArray, q: Int): Pair<Int, Int> {
        var pos = q
        var len = img[pos].toInt() and 0xFF
        pos++
        if (len and 0x80 != 0) {
            len = (len and 0x7F) or ((img[pos].toInt() and 0xFF) shl 7)
            pos++
        }
        return pos to len
    }

    private fun decodeName(tokens: Array<ByteArray>, raw: ByteArray): String {
        val sb = StringBuilder(raw.size * 4)
        for (b in raw) {
            val t = tokens[b.toInt() and 0xFF]
            for (x in t) sb.append((x.toInt() and 0xFF).toChar())
        }
        return sb.toString()
    }

    private fun hex(v: Long) = "0x" + java.lang.Long.toHexString(v)
}
