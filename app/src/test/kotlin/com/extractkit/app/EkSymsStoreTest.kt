package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.486：53361 标定时落盘的那张符号表，形状必须跟 bindko 的 read_syms 对得上，
 * 否则模块加载会退回 9.480 的 Unknown symbol（os error 2）。
 */
class EkSymsStoreTest {

    /** 内核 VA 都是 0xffffff... 这种「无符号超过 Long.MAX」的值，测试里按位解析。 */
    private fun v(hex: String): Long = java.lang.Long.parseUnsignedLong(hex, 16)

    private fun sample(): Map<String, Long> = linkedMapOf(
        "commit_creds" to v("ffffffc080123456"),
        "_text" to v("ffffffc080000000"),
        "init_cred" to v("ffffffc090000000"),
        "__ksymtab_commit_creds" to v("ffffffc0809ffff0"),
        "__kstrtab_init_cred" to v("ffffffc0809fffe0"),
        ".Lpanic_hdr" to v("ffffffc0809fffd0"),
        "z_dup_name" to v("ffffffc080123456"),
    )

    @Test
    fun headerCarriesReleaseAndCount() {
        val t = EkSymsStore.build(sample(), "6.6.118-android15-8-g554929766a0d-abogki544555896-4k")
        val lines = t.split("\n")
        assertEquals("# format: 1", lines[0])
        assertEquals("# kernel_release: 6.6.118-android15-8-g554929766a0d-abogki544555896-4k", lines[1])
        assertEquals("# symbol_count: 4", lines[2])
        assertTrue(lines[3].startsWith("# note:"))
    }

    @Test
    fun dropsMetadataAndDotNames() {
        val t = EkSymsStore.build(sample(), "6.6.0")
        assertFalse(t.contains("__ksymtab_"))
        assertFalse(t.contains("__kstrtab"))
        assertFalse(t.contains(".Lpanic_hdr"))
    }

    @Test
    fun rowsAreNameSpaceZeroXHexSortedByAddress() {
        val t = EkSymsStore.build(sample(), "6.6.0")
        val rows = t.split("\n").filter { it.isNotEmpty() && !it.startsWith("#") }
        assertEquals(4, rows.size)
        assertEquals("_text 0xffffffc080000000", rows[0])
        // 同地址按名字排，commit_creds 在 z_dup_name 前
        assertEquals("commit_creds 0xffffffc080123456", rows[1])
        assertEquals("z_dup_name 0xffffffc080123456", rows[2])
        assertEquals("init_cred 0xffffffc090000000", rows[3])
    }

    @Test
    fun releaseRoundTripsThroughHeader() {
        val bytes = EkSymsStore.build(sample(), "6.1.157-android14-11-g8ad5c88ab453").toByteArray(Charsets.UTF_8)
        assertEquals("6.1.157-android14-11-g8ad5c88ab453", EkSymsStore.releaseIn(bytes))
        assertEquals(null, EkSymsStore.releaseIn("x 0x1\n".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun emptyOrBlankInputsProduceNothingUsable() {
        assertFalse(EkSymsStore.build(emptyMap(), "6.6.0").contains("0x"))
    }

    @Test
    fun structureSidecarIsCanonicalAndStrictlyBoundToRelease() {
        val layout = linkedMapOf("task_cred" to "0x838", "cred_off" to "0x400", "cred_security" to "0x78")
        val text = EkSymsStore.buildStructureText("6.1.157-g17", layout)!!
        assertEquals("format=1\nrelease=6.1.157-g17\ncred_off=0x400\ncred_security=0x78\ntask_cred=0x838\n", text)
        assertEquals(mapOf("cred_off" to "0x400", "cred_security" to "0x78", "task_cred" to "0x838"),
            EkSymsStore.parseStructureText("6.1.157-g17", text))
        assertNull(EkSymsStore.parseStructureText("6.1.157-other", text))
    }

    @Test
    fun structureSidecarRejectsPartialMalformedOrStaleData() {
        assertNull(EkSymsStore.buildStructureText("r", emptyMap()))
        assertNull(EkSymsStore.buildStructureText("r", mapOf("task_cred" to "0x838", "cred_security" to "bad")))
        assertNull(EkSymsStore.buildStructureText("r", mapOf("TaskCred" to "0x838")))
        assertNull(EkSymsStore.parseStructureText("r", "format=1\nrelease=wrong\ncred_off=0x400\n"))
        assertNull(EkSymsStore.parseStructureText("r", "format=1\nrelease=r\ncred_off=0x400\ncred_off=0x400\n"))
        assertNull(EkSymsStore.parseStructureText("r", "format=1\nrelease=r\ncred_off=0x400\ncred_off=bad\n"))
        assertNull(EkSymsStore.parseStructureText("r", "format=1\nrelease=r\n"))
    }

    /** sidecar 在时必须以它为准：旧实现只比 release，文件被改过也照用（tests only 的 evidenceFor 曾做过这层校验）。 */
    @Test
    fun sidecarDecidesWhetherAStoredTableIsUsable() {
        val rel = "6.1.157-android14-11-g8ad5c88ab453"
        val bytes = EkSymsStore.build(sample(), rel).toByteArray(Charsets.UTF_8)
        val good = "format=1\nrelease=$rel\nsha256=" + sha256(bytes) + "\n"
        // 没有 sidecar 的老数据照旧放行（save 只在调用方给了 ambiguous 时才写它）
        assertTrue(EkSymsStore.metaOk(bytes, null))
        assertTrue(EkSymsStore.metaOk(bytes, good))
        // sidecar 说 sha 不对 = 文件被改过
        assertFalse(EkSymsStore.metaOk(bytes, good.replace(sha256(bytes), "0".repeat(64))))
        // sidecar 说的 release 与文件里的不一致
        assertFalse(EkSymsStore.metaOk(bytes, good.replace("release=$rel", "release=6.6.0")))
        // 格式戳不对或没有 sha 行
        assertFalse(EkSymsStore.metaOk(bytes, good.replace("format=1", "format=2")))
        assertFalse(EkSymsStore.metaOk(bytes, "format=1\nrelease=$rel\n"))
    }

    private fun sha256(b: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
}
