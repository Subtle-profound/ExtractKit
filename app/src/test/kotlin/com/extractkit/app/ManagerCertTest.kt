package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * 9.492: 管理器证书自检。
 *
 * 手机上装的管理器不一定是「v2 签名」的 —— 只有 v3 的、重打包只留 v1 的、
 * 甚至被二次签名工具改坏的都见过。内核注册只吃 v2 块里的第一张证书，
 * 所以这里用合成块把三种情况钉死：读得出 / 只有 v3 / 干脆没有签名块。
 */
class ManagerCertTest {

    private fun cert(len: Int, seed: Int): ByteArray =
        ByteArray(len) { ((it * 31 + seed) and 0xFF).toByte() }

    private fun le32(v: Int): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()

    private fun le64(v: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()

    private fun lp(b: ByteArray): ByteArray = le32(b.size) + b

    /** 造一条 v2 value：signers{ signer{ signedData{digests, certs}, sigs, pubkey } } */
    private fun v2Value(c: ByteArray, signers: Int = 1): ByteArray {
        val signedData = lp(le32(0)) + lp(lp(c))          // 空 digests 序列 + 一张证书
        val signer = lp(lp(signedData) + lp(le32(0)) + lp(le32(0)))  // sigs 空、pubkey 空
        val seq = ByteArrayOutputStream()
        repeat(signers) { seq.write(signer) }
        return lp(seq.toByteArray())
    }

    /** 按 APK Signing Block 规范拼一个包，pairs = id to value */
    private fun apk(pairs: List<Pair<Int, ByteArray>>): File {
        val body = ByteArrayOutputStream()
        body.write(ByteArray(64) { 0x41 })                 // 假文件内容
        val pairBytes = ByteArrayOutputStream()
        for ((id, v) in pairs) {
            val len = 4 + v.size
            pairBytes.write(le64(len.toLong()))
            pairBytes.write(le32(id))
            pairBytes.write(v)
        }
        val pairsLen = pairBytes.size()
        val sizeField = (pairsLen + 24).toLong()            // pairs + 尾部 size(8) + magic(16)
        val cd = ByteArray(24) { 0x5A }                    // 假中央目录
        val cdOffset = 64L + 8 + pairsLen + 24
        body.write(le64(sizeField))
        body.write(pairBytes.toByteArray())
        body.write(le64(sizeField))
        body.write("APK Sig Block 42".toByteArray(Charsets.ISO_8859_1))
        body.write(cd)
        val eocd = ByteArray(22)
        System.arraycopy(le32(0x06054B50), 0, eocd, 0, 4)
        System.arraycopy(le32(cdOffset.toInt()), 0, eocd, 16, 4)
        body.write(eocd)
        val f = File.createTempFile("mgr", ".apk")
        f.writeBytes(body.toByteArray())
        return f
    }

    private fun sha(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    @Test
    fun readsFirstV2Cert() {
        val c = cert(1024, 7)
        val f = apk(listOf(0x7109871A.toInt() to v2Value(c), 0xF05368C0.toInt() to v2Value(c)))
        val info = ManagerCert.parse(f)
        assertEquals(1024, info.certSize)
        assertEquals(sha(c), info.sha256)
        assertEquals(1, info.signers)
        assertTrue(info.v3)
        assertTrue(ManagerCert.describe(f).startsWith("cert 1024 B · " + info.sha256.take(8)))
    }

    @Test
    fun countsMultipleSigners() {
        val c = cert(2048, 11)
        val f = apk(listOf(0x7109871A.toInt() to v2Value(c, signers = 3)))
        val info = ManagerCert.parse(f)
        assertEquals(2048, info.certSize)
        assertEquals(3, info.signers)
        assertTrue(ManagerCert.describe(f).contains("多签 3 张"))
    }

    @Test
    fun onlyV3IsNotRegistrable() {
        val c = cert(1024, 13)
        val f = apk(listOf(0xF05368C0.toInt() to v2Value(c)))
        assertNull(ManagerCert.read(f))
        assertEquals("证书读不出 · 内核不会认", ManagerCert.describe(f))
    }

    @Test
    fun plainZipIsNotRegistrable() {
        val f = File.createTempFile("plain", ".apk")
        f.writeBytes(ByteArray(4096) { (it and 0xFF).toByte() })
        assertNull(ManagerCert.read(f))
        assertEquals("证书读不出 · 内核不会认", ManagerCert.describe(f))
    }
}
