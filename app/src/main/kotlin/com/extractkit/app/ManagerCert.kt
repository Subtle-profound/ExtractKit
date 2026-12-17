package com.extractkit.app

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * 9.492：管理器 APK 的 v2 签名证书读取。
 *
 * 53361 链要在 finit_module 之前把管理器的证书写进 /data/adb/ksu/.dynamic_managers
 * （引擎 mgrreg 做同样的事）。这里在 App 侧复算一遍，只为了在管理器面板里
 * 显示「这个管理器能不能被内核认」—— 证书读不出来 = 写了也是白写。
 *
 * 只解析 APK Signature Scheme v2（id 0x7109871a）；v3 单独存在时 v2 也一定在
 * （v3 要求 v2 同块共存），所以读不到 v2 就是真的没有可注册材料。
 */
object ManagerCert {

    data class Info(
        /** 第一张证书 DER 的字节数 —— 直接进 .dynamic_managers 的 cert_size 字段 */
        val certSize: Int,
        /** 证书 DER 的 sha256（小写 hex，64 字符） */
        val sha256: String,
        /** v2 块的 signer 数（>1 说明多签，内核只读第一张，需要人工确认） */
        val signers: Int,
        /** 这条 v2 块是不是还要 v3 才完整（仅做提示，不参与注册） */
        val v3: Boolean,
    ) {
        fun short() = "cert " + certSize + " B · " + sha256.take(8)
    }

    private const val V2 = 0x7109871A
    private const val V3 = 0xF05368C0.toInt()
    private const val EOCD = 0x06054B50
    private const val MAGIC = "APK Sig Block 42"

    fun read(apk: File): Info? = runCatching { parse(apk) }.getOrNull()

    fun parse(apk: File): Info {
        RandomAccessFile(apk, "r").use { f ->
            val len = f.length()
            if (len < 32) error("too small")
            val tailLen = minOf(len, 65557L).toInt()
            val tail = ByteArray(tailLen)
            f.seek(len - tailLen)
            f.readFully(tail)
            var eo = -1
            var i = tailLen - 22
            while (i >= 0) {
                if (le32(tail, i) == EOCD) { eo = i; break }
                i--
            }
            if (eo < 0) error("no EOCD")
            val cdOff = le32(tail, eo + 16).toLong() and 0xFFFFFFFFL
            if (cdOff < 32 || cdOff > len) error("bad cd offset")
            val hdrLen = minOf(cdOff, 32L).toInt()
            val hdr = ByteArray(hdrLen)
            f.seek(cdOff - hdrLen)
            f.readFully(hdr)
            val magicAt = hdrLen - 16
            if (String(hdr, magicAt, 16, Charsets.ISO_8859_1) != MAGIC) error("no signing block")
            val sizeBefore = le64(hdr, hdrLen - 24)
            val blockLen = sizeBefore + 8
            if (blockLen > cdOff) error("block too big")
            val block = ByteArray(blockLen.toInt())
            f.seek(cdOff - blockLen)
            f.readFully(block)
            val bb = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
            bb.position(8)
            var v2: ByteArray? = null
            var hasV3 = false
            while (bb.remaining() > 24) { // 结尾 24 B = size(8)+magic(16)
                val pairLen = bb.long
                if (pairLen < 4 || pairLen > bb.remaining()) break
                val id = bb.int
                val valLen = (pairLen - 4).toInt()
                if (id == V2) { v2 = ByteArray(valLen); bb.get(v2) }
                else if (id == V3) { hasV3 = true; bb.position(bb.position() + valLen) }
                else bb.position(bb.position() + valLen)
            }
            val v = v2 ?: error("no v2 block")
            val sb = ByteBuffer.wrap(v).order(ByteOrder.LITTLE_ENDIAN)
            val signersLen = sb.int
            if (signersLen <= 0 || signersLen > sb.remaining()) error("bad signers")
            val signersEnd = sb.position() + signersLen
            var signers = 0
            var cert: ByteArray? = null
            while (sb.position() < signersEnd) {
                val signerLen = sb.int
                if (signerLen <= 0 || signerLen > sb.remaining()) error("bad signer")
                val signerEnd = sb.position() + signerLen
                signers++
                // signed data: digests 序列 → certificates 序列（取第一张）
                val sdLen = sb.int
                if (sdLen <= 0 || sdLen > sb.remaining()) error("bad signed data")
                val digLen = sb.int
                if (digLen > 0) sb.position(sb.position() + digLen)
                val certsLen = sb.int
                if (certsLen < 0 || certsLen > signerEnd - sb.position()) error("bad certs")
                val certsEnd = sb.position() + certsLen
                while (sb.position() < certsEnd) {
                    val n = sb.int
                    if (n <= 0 || n > sb.remaining()) error("bad cert")
                    if (cert == null) { val c = ByteArray(n); sb.get(c); cert = c }
                    else sb.position(sb.position() + n)
                }
                sb.position(signerEnd)   // 跳过 signatures / publicKey
            }
            val c = cert ?: error("no cert")
            val md = MessageDigest.getInstance("SHA-256").digest(c)
            return Info(c.size, md.joinToString("") { "%02x".format(it) }, signers, hasV3)
        }
    }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun le64(b: ByteArray, off: Int): Long {
        var v = 0L
        for (k in 7 downTo 0) v = (v shl 8) or (b[off + k].toLong() and 0xFF)
        return v
    }

    /** 给管理器面板用：包里能不能拿到可注册的证书 */
    fun describe(apk: File): String {
        val i = read(apk) ?: return "证书读不出 · 内核不会认"
        val warn = if (i.signers > 1) " · 多签 " + i.signers + " 张" else ""
        return i.short() + warn
    }
}
