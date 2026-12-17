package com.extractkit.app

import java.nio.charset.StandardCharsets

/** In-memory ELF64 relocatable module adaptation. Bundled official KO assets stay untouched. */
internal object Ek98937Module {
    private const val ELF_HEADER = 0x40
    private const val SECTION_HEADER = 64

    /** Return a copy with .modinfo re-appended for [release], or null if the ELF cannot be adapted safely. */
    fun adapt(source: ByteArray, release: String): ByteArray? {
        if (release.isEmpty() || release.length > 127 || release.any { it.code < 0x21 || it.code > 0x7e }) return null
        if (source.size < ELF_HEADER || u8(source, 0) != 0x7f || u8(source, 1) != 0x45 || u8(source, 2) != 0x4c || u8(source, 3) != 0x46) return null
        if (u8(source, 4) != 2 || u8(source, 5) != 1) return null // ELF64 little-endian
        if (u16(source, 16) != 1 || u16(source, 18) != 183) return null // ET_REL, EM_AARCH64
        val shoff = u64(source, 0x28)
        val shentsize = u16(source, 0x3a)
        // ELF64 extended numbering: real count lives in section 0 sh_size when shnum == 0.
        if (u16(source, 0x3c) == 0 && (shoff < ELF_HEADER.toLong() || shoff > source.size.toLong() - 40)) return null
        val shnum = if (u16(source, 0x3c) == 0) u64(source, (shoff + 32).toInt()).let { if (it > 0 && it < 65536) it.toInt() else 0 } else u16(source, 0x3c)
        val shstrndx = u16(source, 0x3e)
        if (shoff < ELF_HEADER.toLong() || shentsize < SECTION_HEADER || shnum < 3 || shstrndx == 0 || shstrndx >= shnum) return null
        if (shoff > source.size.toLong() || shnum.toLong() * shentsize > source.size.toLong() - shoff) return null
        val shstr = section(source, shoff, shentsize, shstrndx) ?: return null
        val strOff = shstr.second
        val strSize = shstr.third
        if (strOff < 0 || strSize < 1 || strOff + strSize > source.size) return null
        var found = -1
        var foundOff = -1
        var foundSize = -1
        var foundAlign = 1L
        for (i in 1 until shnum) {
            val h = sectionHeaderOffset(shoff, shentsize, i)
            val nameOff = u32(source, h)
            if (nameOff < 0 || nameOff >= strSize) return null
            val name = cString(source, strOff + nameOff, strOff + strSize) ?: return null
            if (name == ".modinfo") {
                if (found >= 0) return null // ambiguous target section
                val s = section(source, shoff, shentsize, i) ?: return null
                found = i; foundOff = s.second; foundSize = s.third; foundAlign = s.fourth
            }
        }
        if (found < 0 || foundOff < 0 || foundSize < 1 || foundOff.toLong() + foundSize > source.size) return null
        if (foundAlign <= 0 || foundAlign > 4096 || foundAlign and (foundAlign - 1) != 0L) return null
        val oldModinfo = source.copyOfRange(foundOff, foundOff + foundSize)
        var oldMagicValue: String? = null
        var keyPos = -1
        var p = 0
        while (p < oldModinfo.size) {
            var q = p
            while (q < oldModinfo.size && oldModinfo[q] != 0.toByte()) q++
            if (q >= oldModinfo.size) return null // unterminated entry
            val str = String(oldModinfo, p, q - p, StandardCharsets.US_ASCII)
            if (str.startsWith("vermagic=")) {
                if (keyPos >= 0) return null
                keyPos = p
                val value = str.substring("vermagic=".length)
                val space = value.indexOf(' ')
                if (value.isEmpty() || space <= 0 || value.any { it.code < 0x20 || it.code > 0x7e }) return null
                oldMagicValue = value
            }
            p = q + 1
        }
        val oldValue = oldMagicValue
        if (keyPos < 0 || oldValue == null) return null
        val suffix = oldValue.substring(oldValue.indexOf(' '))
        val magic = release + suffix
        if (magic.length > 255 || magic.toByteArray(StandardCharsets.US_ASCII).any { it == 0.toByte() }) return null
        val blob = oldModinfo.copyOf()
        for (i in 0 until "vermagic=".length) blob[keyPos + i] = "zermagic="[i].code.toByte()
        val newEntry = ("vermagic=" + magic).toByteArray(StandardCharsets.US_ASCII)
        if (blob.size.toLong() + newEntry.size.toLong() + 1 > Int.MAX_VALUE - 4096) return null
        val newBlobSize = blob.size + newEntry.size + 1
        val newOff = ((source.size.toLong() + foundAlign - 1) / foundAlign) * foundAlign
        if (newOff + newBlobSize.toLong() > Int.MAX_VALUE - 8) return null
        val out = source.copyOf(newOff.toInt() + newBlobSize)
        blob.copyInto(out, newOff.toInt()); newEntry.copyInto(out, newOff.toInt() + blob.size); out[newOff.toInt() + blob.size + newEntry.size] = 0
        val h = sectionHeaderOffset(shoff, shentsize, found)
        putU64(out, h + 24, newOff)
        putU64(out, h + 32, newBlobSize.toLong())
        return out
    }

    /** Current vermagic value from .modinfo (diagnostics and tests). */
    fun vermagicOf(source: ByteArray): String? {
        if (source.size < ELF_HEADER || u16(source, 16) != 1 || u16(source, 18) != 183) return null
        val shoff = u64(source, 0x28); val shentsize = u16(source, 0x3a); val shstrndx = u16(source, 0x3e)
        if (u16(source, 0x3c) == 0 && (shoff < ELF_HEADER.toLong() || shoff > source.size.toLong() - 40)) return null
        val shnum = if (u16(source, 0x3c) == 0) u64(source, (shoff + 32).toInt()).let { if (it > 0 && it < 65536) it.toInt() else 0 } else u16(source, 0x3c)
        if (shoff < ELF_HEADER.toLong() || shentsize < SECTION_HEADER || shnum < 3 || shstrndx == 0 || shstrndx >= shnum) return null
        if (shoff > source.size.toLong() || shnum.toLong() * shentsize > source.size.toLong() - shoff) return null
        val str = section(source, shoff, shentsize, shstrndx) ?: return null
        for (i in 1 until shnum) {
            val h = sectionHeaderOffset(shoff, shentsize, i)
            val nameOff = u32(source, h); if (nameOff < 0 || nameOff >= str.third) return null
            val name = cString(source, str.second + nameOff, str.second + str.third) ?: return null
            if (name != ".modinfo") continue
            val s = section(source, shoff, shentsize, i) ?: return null
            var p = s.second; val end = s.second + s.third; if (end > source.size) return null
            while (p < end) {
                var q = p; while (q < end && source[q] != 0.toByte()) q++
                if (q >= end) return null
                val line = String(source, p, q - p, StandardCharsets.US_ASCII)
                if (line.startsWith("vermagic=")) return line.substring("vermagic=".length)
                p = q + 1
            }
            return null
        }
        return null
    }

    private fun sectionHeaderOffset(shoff: Long, size: Int, index: Int): Int = (shoff + index.toLong() * size).toInt()
    private data class Section(val type: Int, val second: Int, val third: Int, val fourth: Long)
    private fun section(b: ByteArray, shoff: Long, size: Int, index: Int): Section? {
        val h = sectionHeaderOffset(shoff, size, index)
        if (h < 0 || h + SECTION_HEADER > b.size) return null
        val off = u64(b, h + 24); val len = u64(b, h + 32); val align = u64(b, h + 48)
        if (off < 0 || off > Int.MAX_VALUE || len < 0 || len > Int.MAX_VALUE || off + len > b.size) return null
        return Section(u32(b, h + 4), off.toInt(), len.toInt(), align)
    }
    private fun cString(b: ByteArray, from: Int, limit: Int): String? {
        if (from < 0 || limit > b.size || from >= limit) return null
        var q = from; while (q < limit && b[q] != 0.toByte()) q++
        if (q >= limit) return null
        return String(b, from, q - from, StandardCharsets.US_ASCII)
    }
    private fun u8(b: ByteArray, o: Int): Int = b[o].toInt() and 0xff
    private fun u16(b: ByteArray, o: Int): Int = u8(b, o) or (u8(b, o + 1) shl 8)
    private fun u32(b: ByteArray, o: Int): Int = u16(b, o) or (u16(b, o + 2) shl 16)
    private fun u64(b: ByteArray, o: Int): Long = u32(b, o).toLong() and 0xffffffffL or ((u32(b, o + 4).toLong() and 0xffffffffL) shl 32)
    private fun putU64(b: ByteArray, o: Int, v: Long) { for (i in 0..7) b[o + i] = (v ushr (8 * i)).toByte() }
}