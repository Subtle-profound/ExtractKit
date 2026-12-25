package com.extractkit.app

/** EK-98260 profile values derived from one kernel image (link-time addresses, no KASLR slide). */
internal data class Ek98260Calibration(
    val ok: Boolean,
    val profile: String? = null,
    val values: List<Pair<String, String>> = emptyList(),
    val reason: String? = null,
)

/**
 * Port of CVE-2026-98260 official timer-extract's kbuild derivation.  Addresses in the
 * disassembler are relative to _text (the first byte of the decompressed kernel image).
 * No addresses here are compiled-in: every result becomes an editable EK-98260 profile.
 */
internal object Ek98260Arm64 {
    internal const val MASK: ULong = 0xFFFFFFFFFFFFFFFFUL
    internal fun word(code: ByteArray, off: Int): ULong {
        if (off < 0 || off + 4 > code.size) return 0UL
        return ((code[off].toULong() and 0xffUL) shl 0) or
            ((code[off + 1].toULong() and 0xffUL) shl 8) or
            ((code[off + 2].toULong() and 0xffUL) shl 16) or
            ((code[off + 3].toULong() and 0xffUL) shl 24)
    }
    internal fun signed(v: Long, bits: Int): Long =
        if (bits == 64) v else (v shl (64 - bits)) shr (64 - bits)

    /**
     * Exact state-machine semantics of official find_cache_alloc_site(): track ADRP page,
     * ADD/ADRP loaded base, remember an LDR whose address equals cacheRel, then return the
     * relative address just after the first BL to one of allocFns. Other instructions do
     * not invalidate the tracked registers. Returns relative code address, not absolute.
     */
    fun findCacheAllocSite(code: ByteArray, funcRel: ULong, extent: ULong, cacheRel: ULong, allocFns: Set<ULong>): ULong? {
        val adrp = HashMap<Int, ULong>()
        val loaded = HashMap<Int, MutableSet<ULong>>()
        var pending: Int? = null
        val count = ((extent.toLong() + 3) / 4)
        for (i in 0L until count) {
            val rel = funcRel + (i * 4).toULong()
            val w = word(code, rel.toInt()).toLong() and 0xffffffffL
            val pc = rel
            if ((w and 0xFC000000L) == 0x94000000L) {
                val imm26 = signed(w and 0x03FFFFFFL, 26)
                val target = (pc.toLong() + imm26 * 4).toULong() and MASK
                val p = pending
                if (p != null) {
                    if (target in allocFns) return pc + 4UL
                    pending = null
                }
            } else if ((w and 0x9F000000L) == 0x90000000L) {
                val rd = (w and 0x1FL).toInt()
                val imm21 = (((w ushr 5) and 0x7FFFFL) shl 2) or ((w ushr 29) and 0x3L)
                val simm = signed(imm21, 21)
                val page = (pc and 0xFFFFFFFFFFFFF000UL) + (simm.toULong() shl 12)
                adrp[rd] = page and 0xFFFFFFFFFFFFFFFFUL
                loaded.remove(rd)
            } else if ((w and 0xFF000000L) == 0x91000000L) {
                val rd = (w and 0x1FL).toInt(); val rn = ((w ushr 5) and 0x1FL).toInt()
                val imm12 = (w ushr 10) and 0xFFFL
                val imm = if ((w and (1L shl 22)) != 0L) imm12 shl 12 else imm12
                val bases = loaded[rn] ?: listOfNotNull(adrp[rn])
                if (bases.isNotEmpty()) loaded[rd] = bases.mapTo(HashSet()) { (it + imm.toULong()) and MASK }
            } else if ((w and 0xFFE00C00L) == 0x9A800000L) {
                // CSEL selects between two caches at runtime (preempt/non-preempt); both are possible bases.
                val rd = (w and 0x1FL).toInt(); val rn = ((w ushr 5) and 0x1FL).toInt(); val rm = ((w ushr 16) and 0x1FL).toInt()
                val bases = HashSet<ULong>()
                loaded[rn]?.let { bases.addAll(it) }; loaded[rm]?.let { bases.addAll(it) }
                if (bases.isNotEmpty()) loaded[rd] = bases
            } else if ((w and 0xFFC00000L) == 0xF9400000L) {
                val rt = (w and 0x1FL).toInt(); val rn = ((w ushr 5) and 0x1FL).toInt()
                val imm = ((w ushr 10) and 0xFFFL) shl 3
                val bases = loaded[rn] ?: listOfNotNull(adrp[rn])
                if (bases.any { ((it + imm.toULong()) and MASK) == cacheRel }) pending = rt
            }
        }
        return null
    }
}

internal object Ek98260Calibrator {
    val KEYS = listOf(
        "static_timer_site", "timer_site_low21", "copy_process_low21", "selinux_state", "panic_on_warn",
        "root_user", "init_user_ns", "init_ucounts", "init_groups", "off_task_cred", "cred_req",
        "cred_alloc", "timer_alloc", "task_alloc_bytes", "task_alloc_max", "cred_uid_off", "selinux_cred_off",
    )
    private val DATA = listOf("selinux_state", "panic_on_warn", "root_user", "init_user_ns", "init_ucounts", "init_groups")
    private val SUFFIX = Regex("\\.(?:llvm|isra|constprop)\\..+$")

    private fun fail(why: String) = Ek98260Calibration(false, reason = why)

    private fun resolve(symbols: Map<String, Long>, name: String): ULong? {
        symbols[name]?.let { return it.toULong() }
        val hits = symbols.entries.filter { SUFFIX.containsMatchIn(it.key) && it.key.replace(SUFFIX, "") == name }
            .map { it.value.toULong() }.toSet()
        return hits.singleOrNull()
    }

    private fun extents(symbols: Map<String, Long>, textBase: ULong): List<ULong> {
        val r = symbols.values.mapNotNull { v ->
            val u = v.toULong()
            if (u >= textBase && u - textBase <= 0x20000000UL) u - textBase else null
        }.toSet().sorted()
        return r
    }

    private fun extentOf(rel: ULong, sorted: List<ULong>): ULong {
        val idx = sorted.binarySearch(rel)
        val next = if (idx >= 0) sorted.getOrNull(idx + 1) else sorted.getOrNull(-idx - 1)
        val cap = rel + 0x20000UL
        return if (next != null && next > rel && next < cap) next else cap
    }

    private fun site(image: ByteArray, rel: ULong, extent: ULong, cache: ULong?, alloc: Set<ULong>): ULong? {
        if (cache == null || alloc.isEmpty() || rel >= image.size.toULong()) return null
        return Ek98260Arm64.findCacheAllocSite(image, rel, extent, cache, alloc)?.takeIf { it > rel }
    }

    fun derive(release: String, image: ByteArray, textBase: Long, symbols: Map<String, Long>, btf: Btf): Ek98260Calibration {
        if (release.isBlank() || release.any { it.isWhitespace() } || release.length >= 128) return fail("invalid kernel release")
        if (image.isEmpty() || textBase == 0L) return fail("missing kernel image or _text base")
        val base = textBase.toULong()
        val sorted = extents(symbols, base)
        fun rel(name: String): ULong? = resolve(symbols, name)?.let { if (it >= base) it - base else null }
        fun function(name: String): Pair<ULong, ULong>? {
            val r = rel(name) ?: return null
            val e = extentOf(r, sorted)
            if (r >= image.size.toULong()) return null
            return r to e
        }
        val timer = function("do_timer_create") ?: return fail("missing do_timer_create")
        val timerCache = rel("posix_timers_cache") ?: return fail("missing posix_timers_cache")
        val timerAlloc = listOf("kmem_cache_alloc_noprof", "kmem_cache_alloc").mapNotNull { rel(it) }.toSet()
        var timerSite = site(image, timer.first, timer.second, timerCache, timerAlloc)
        if (timerSite == null) {
            // 6.12.81 moves the cache allocation into alloc_posix_timer; record the real return site.
            val helper = function("alloc_posix_timer")
            var called = false
            if (helper != null) {
                val count = ((timer.second - timer.first).toLong() + 3) / 4
                for (i in 0L until count) {
                    val at = timer.first + (i * 4).toULong()
                    val w = Ek98260Arm64.word(image, at.toInt()).toLong() and 0xffffffffL
                    if ((w and 0xFC000000L) == 0x94000000L) {
                        val imm26 = Ek98260Arm64.signed(w and 0x03FFFFFFL, 26)
                        if (((at.toLong() + imm26 * 4).toULong() and Ek98260Arm64.MASK) == helper.first) { called = true; break }
                    }
                }
            }
            if (called && helper != null) timerSite = site(image, helper.first, helper.second, timerCache, timerAlloc)
        }
        val resolvedTimerSite = timerSite ?: return fail("do_timer_create: cache allocation call site not found")

        val taskNames = listOf("kmem_cache_alloc_node_noprof", "kmem_cache_alloc_node", "kmem_cache_alloc_noprof", "kmem_cache_alloc")
        val taskAlloc = taskNames.mapNotNull { rel(it) }.toSet()
        val taskCache = rel("task_struct_cachep") ?: return fail("missing task_struct_cachep")
        val copy = function("copy_process") ?: return fail("missing copy_process")
        val taskSite = site(image, copy.first, copy.second, taskCache, taskAlloc)
            ?: function("dup_task_struct")?.let { site(image, it.first, it.second, taskCache, taskAlloc) }
            ?: return fail("copy_process/dup_task_struct: cache allocation call site not found")

        val data = DataValues(DATA.map { name -> resolve(symbols, name) ?: return fail("missing symbol $name") })
        val taskBytes = btf.sizeOf("task_struct") ?: return fail("BTF missing task_struct")
        val credSize = btf.sizeOf("cred") ?: return fail("BTF missing cred")
        val timerSize = btf.sizeOf("k_itimer") ?: return fail("BTF missing k_itimer")
        val offCred = btf.memberOffset("task_struct", "cred")?.takeIf { it >= 0 } ?: return fail("BTF missing task_struct.cred")
        val uidOff = btf.memberOffset("cred", "uid")?.takeIf { it >= 0 } ?: return fail("BTF missing cred.uid")
        if (taskBytes <= 0 || credSize <= 0 || timerSize <= 0) return fail("invalid BTF sizes")
        val timerAllocSize = alignUp(timerSize, 8)
        val credAlloc = alignUp(credSize, 64)
        val kmi = release.substringBefore('-').split('.').take(2).joinToString(".")
        val maxBytes = when (kmi) {
            "6.1", "6.6" -> 0x16c0
            "6.12" -> 0x1640
            else -> taskBytes
        }
        if (uidOff != 4 && uidOff != 8) return fail("unsupported cred.uid offset: $uidOff")
        if (credSize != 0xb0 && credSize != 0xb8) return fail("unsupported cred size: $credSize")
        if (credAlloc != 0xc0) return fail("unsupported cred allocation size: $credAlloc")
        // Same admission check as timer.c fake_layout_supported(): generating an unusable profile would lie.
        val usable = (uidOff == 4 && credSize == 0xb0) || (uidOff == 8 && credSize == 0xb8)
        if (!usable || credAlloc != 0xc0) return fail("cred layout is not executable by EK-98260 runtime")

        val values = listOf(
            base + resolvedTimerSite,                      // static_timer_site (link address, slide is runtime-only)
            resolvedTimerSite and 0x1fffffUL,              // timer_site_low21
            taskSite and 0x1fffffUL,               // copy_process_low21
            data.selinux, data.panic, data.root, data.initUserNs, data.ucounts, data.groups,
            offCred.toULong(), credSize.toULong(), credAlloc.toULong(), timerAllocSize.toULong(),
            taskBytes.toULong(), maxBytes.toULong(), uidOff.toULong(), (if (uidOff == 4) 0 else 8).toULong(),
        )
        // Reuse the same parser/semantic gate as the on-device store and C payload.
        val text = render(release, KEYS.zip(values.map { "0x" + it.toString(16) }).toMap())
        if (!Ek98260Profiles.validText(text, release)) return fail("derived values failed profile geometry checks")
        return Ek98260Calibration(true, text, KEYS.zip(values.map { "0x" + it.toString(16) }))
    }

    private fun alignUp(v: Int, a: Int): Int = ((v + a - 1) / a) * a

    private class DataValues(v: List<ULong>) {
        val selinux = v[0]; val panic = v[1]; val root = v[2]; val initUserNs = v[3]; val ucounts = v[4]; val groups = v[5]
    }

    fun render(release: String, values: Map<String, String>): String = buildString {
        append("# EK-98260 calibrated kernel profile (editable text; link-time addresses)\n")
        append("release=").append(release).append('\n')
        for (k in KEYS) append(k).append('=').append(values.getValue(k)).append('\n')
    }
}
