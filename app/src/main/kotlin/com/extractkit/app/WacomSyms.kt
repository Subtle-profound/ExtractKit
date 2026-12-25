package com.extractkit.app

/**
 * 9.404: the ko-syms table is now produced by calibration as well.
 *
 * Why: the privileged finalizer's ko_patch path calls ko_syms_check(), and the table's
 * ---------------------------------------------------------------
 *   # kernel_release: <uname -r>
 * ---------------------------------------------------------------
 * header must equal the running release exactly (ko_patch.c:397 validate_syms_header).
 * A table from another build fails with syms_release inside the finalizer, after the
 * payload has already reached uid=0/permissive. Only complete tables for this exact
 * release may leave the cache; other kernels generate their own from boot.img.
 *
 * The name set is not the same across families (6.12 has _noprof / sized_strscpy /
 * __fortify_panic), so the template is picked by kernel family, and only the
 * addresses come from the calibrated kallsyms.
 */
internal object WacomSyms {

    /** 6.12 name set. */
    const val ASSET_612: String =
        "payload/ek99491tracefs/ek99491tracefs_syms-6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.txt"

    /** 6.6 (and older families): no _noprof symbols. */
    const val ASSET_66: String = "payload/ek99491tracefs/ek99491tracefs_syms-6.6.118-android15-8-g554929766a0d-abogki544555896-4k.txt"

    fun templateAsset(family: String?): String = if (family == "6.12") ASSET_612 else ASSET_66

    /** 9.716: all manager ko UND imports + loader anchors (435 names); runtime calibration
     *  uses this instead of the 22–28-name family template so future ko_patch symbols
     *  never force another app update. Emitted by tools/gen-full-syms.py. */
    const val UNION_ASSET: String = "symlib/UND_UNION.txt"

    /** Name list from the packaged union asset; blank when absent. */
    fun unionNames(text: String): List<String> = text.lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .distinct()
        .toList()

    /** Name column of a ko-syms table (headers and blanks skipped). */
    fun names(text: String): List<String> = text.lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .map { it.substringBefore(' ').substringBefore('\t') }
        .filter { it.isNotEmpty() }
        .distinct()
        .toList()

    /**
     * Mirror validate_syms_header() and the row shape ko_patch parses. Only
     * complete tables emitted for this exact release may be cached or deployed.
     */
    fun validate(text: String, release: String): List<String> {
        val p = ArrayList<String>()
        if (text.isEmpty()) return listOf("symbol table is empty")
        if (release.isBlank() || release.any { it.isWhitespace() }) return listOf("release must be one non-blank token")
        var fmt = -1
        var hdr = ""
        var declared = -1
        var entries = 0
        val seen = HashSet<String>()
        for (raw in text.split('\n')) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (raw.toByteArray(Charsets.UTF_8).size > 510) { p.add("symbol table line exceeds C line buffer"); break }
            if (line.startsWith("#")) {
                val colon = line.indexOf(':')
                if (colon < 0) continue
                when (line.substring(1, colon).trim()) {
                    "format" -> {
                        if (fmt != -1) p.add("duplicate format header")
                        fmt = line.substring(colon + 1).trim().toIntOrNull() ?: -2
                    }
                    "kernel_release" -> {
                        if (hdr.isNotEmpty()) p.add("duplicate kernel_release header")
                        hdr = line.substring(colon + 1).trim()
                    }
                    "symbol_count" -> {
                        if (declared != -1) p.add("duplicate symbol_count header")
                        declared = line.substring(colon + 1).trim().toIntOrNull() ?: -2
                    }
                }
                continue
            }
            entries++
            val cols = line.split(Regex("[ \\t]+"))
            if (cols.size != 2 || !Regex("(?:0[xX])?[0-9A-Fa-f]+").matches(cols[1])) {
                p.add("malformed symbol row: " + line.take(80))
            } else if (cols[1].trimStart('0', 'x', 'X').isEmpty()) {
                p.add("zero symbol address: " + cols[0])
            }
            if (!seen.add(cols[0])) p.add("duplicate symbol: " + cols[0])
        }
        if (fmt != 1) p.add("symbol table format must be 1")
        if (hdr.isEmpty()) p.add("symbol table has no kernel_release header")
        else if (hdr != release) p.add("symbol table kernel_release does not equal running release")
        if (declared <= 0 || declared != entries) p.add("symbol_count must equal non-comment rows (declared=" + declared + ", entries=" + entries + ")")
        return p.distinct()
    }

    data class Built(val text: String, val symbols: Int, val missing: List<String>)

    /**
     * Same shape as the pinned tables: format/kernel_release/symbol_count/note header plus
     * "<name> <hex>" rows; the validator checks format, exact release, and declared row count. symbol_count counts the emitted rows (the validator compares
     * it with the real entry count), and names absent from this kallsyms are dropped.
     */
    fun build(template: String, release: String, addrs: Map<String, Long>): Built {
        val rows = ArrayList<String>()
        val missing = ArrayList<String>()
        for (n in names(template)) {
            val a = addrs[n] ?: 0L
            if (a == 0L) {
                missing.add(n)
                continue
            }
            rows.add(n + " " + java.lang.Long.toHexString(a))
        }
        val text = buildString {
            append("# format: 1\n")
            append("# kernel_release: ").append(release).append('\n')
            append("# symbol_count: ").append(rows.size).append('\n')
            append("# note: link-time VAs; ko_patch adds the boot slide\n")
            for (r in rows) append(r).append('\n')
        }
        return Built(text, rows.size, missing)
    }

    /** 9.716: build the full superset table from the 435-name union and this kernel's kallsyms. */
    fun buildUnion(unionText: String, release: String, addrs: Map<String, Long>): Built {
        val rows = ArrayList<String>()
        val missing = ArrayList<String>()
        for (n in unionNames(unionText)) {
            val a = addrs[n] ?: 0L
            if (a == 0L) { missing.add(n); continue }
            rows.add(n + " " + java.lang.Long.toHexString(a))
        }
        rows.sort()
        val text = buildString {
            append("# format: 1\n")
            append("# kernel_release: ").append(release).append('\n')
            append("# symbol_count: ").append(rows.size).append('\n')
            append("# note: full UND-union superset; ko_patch adds the boot slide\n")
            for (r in rows) append(r).append('\n')
        }
        return Built(text, rows.size, missing)
    }
}
