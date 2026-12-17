package com.extractkit.app

/**
 * Release-exact GhostLock parameters taken from the calibration kallsyms sidecar.
 * Link-time addresses are parsed as unsigned: arm64 kernel VAs have bit 63 set.
 */
internal object Ek98937Profile {
    data class Symbols(val stext: ULong, val initTask: ULong) {
        val initTaskOffset: ULong get() = initTask - stext
    }

    /** Accepts only the EkSymsStore NAME 0xADDR format; malformed or conflicting rows fail closed. */
    fun parse(text: ByteArray?): Symbols? {
        if (text == null || text.isEmpty()) return null
        var stext: ULong? = null
        var initTask: ULong? = null
        for (raw in String(text, Charsets.UTF_8).split('\n')) {
            val line = raw.trimEnd('\r')
            if (line.isEmpty()) continue
            if (line.startsWith("#")) {
                // build() emits comment headers only before rows; headers inside data are malformed.
                if (stext != null || initTask != null) return null
                continue
            }
            val parts = line.split(' ')
            if (parts.size != 2 || parts[0].isEmpty()) return null
            val addr = parts[1]
            if (!addr.startsWith("0x") || addr.length !in 3..18 || !addr.removePrefix("0x").all { it in "0123456789abcdefABCDEF" }) return null
            val value = addr.removePrefix("0x").toULongOrNull(16) ?: return null
            when (parts[0]) {
                "_stext" -> {
                    if (stext != null && stext != value) return null
                    stext = value
                }
                "init_task" -> {
                    if (initTask != null && initTask != value) return null
                    initTask = value
                }
                else -> continue
            }
        }
        val base = stext ?: return null
        val task = initTask ?: return null
        if (task <= base) return null
        // The chain accepts at most 16 hex digits after 0x and a signed Long for arithmetic.
        if (task - base > Long.MAX_VALUE.toULong()) return null
        return Symbols(base, task)
    }

    fun initTaskOffset(text: ByteArray?): String? {
        val symbols = parse(text) ?: return null
        return "0x" + java.lang.Long.toHexString(symbols.initTaskOffset.toLong())
    }

    /** Null means no usable release-exact calibration; callers must not guess another kernel layout. */
    fun initTaskOffsetFor(ctx: android.content.Context, kernel: String): String? =
        initTaskOffset(EkSymsStore.textForExact(ctx, kernel))

}
