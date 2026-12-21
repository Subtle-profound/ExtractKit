package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class M6CalibTest {
    private val g84 = "6.1.157-android14-11-g84ffa64b710b"
    private val geea = "6.1.157-android14-11-geea2a15bc40e"
    private fun u(hex: String): Long = java.lang.Long.parseUnsignedLong(hex, 16)

    private fun template(): String = listOf(
        "release=$g84",
        "hid_sites=0xffffffc0090421c8,0xffffffc0090421c8",
        "wacom_sites=0xffffffc008af97e4",
        "data_sites=0xffffffc008afb914,0xffffffc008afb914",
        "skb_site=0xffffffc0080c9ee0",
        "wacom_hid_str=0xffffffc009669b61",
        "selinux_avc=0xffffffc00a849b88",
    ).joinToString("\n")

    /** 造一份最小镜像：两处 BL 到 kmem_cache_alloc，返址低 21 位分别是 0x1004 / 0x3004。 */
    private fun kernelAndSyms(base: Long): Pair<ByteArray, Map<String, Long>> {
        val kern = ByteArray(0x4000)
        fun bl(off: Int, targetOff: Int) {
            // imm 是 26 位符号字段，负偏移必须截断到 26 位再塞进 opcode，
            // 否则高位 0xFF.. 会冲掉 0x94 BL opcode（真实内核里的 BL 本来就是 26 位 imm）。
            val imm = ((targetOff - off) / 4) and 0x03FFFFFF
            val w = 0x94000000.toInt() or imm
            kern[off] = (w and 0xFF).toByte()
            kern[off + 1] = ((w shr 8) and 0xFF).toByte()
            kern[off + 2] = ((w shr 16) and 0xFF).toByte()
            kern[off + 3] = ((w shr 24) and 0xFF).toByte()
        }
        bl(0x1000, 0x2000)
        bl(0x3000, 0x2000)
        val syms = linkedMapOf<String, Long>(
            "prepare_creds" to base + 0x1000,
            "avc_node_alloc" to base + 0x3000,
            "kmem_cache_alloc" to base + 0x2000,
            "uhid_hid_driver" to u("ffffffc00a67c310"),
            "uhid_hid_start" to u("ffffffc008ac6418"),
            "uhid_raw_request" to u("ffffffc008ac6864"),
            "hid_open_report" to u("ffffffc00904076c"),
            "selinux_state" to u("ffffffc00a84b3a8"),
            "wacom_udev_list_lock" to u("ffffffc00a682090"),
            "wacom_driver" to u("ffffffc00a681c98"),
            "uhid_device_add_worker" to u("ffffffc008ac7c1c"),
        )
        return kern to syms
    }

    @Test fun supported98260AllowsDynamicAdaptation() {
        assertTrue(M6Calib.supported98260(g84).contains("△"))
        assertTrue(M6Calib.supported98260(g84).contains("动态生成"))
        assertTrue(M6Calib.supported98260("6.1.157-android14-11-g7db56fb8f741").contains("△"))
        assertTrue(M6Calib.supported98260(geea).contains("✗"))
        assertTrue(M6Calib.supported98260(geea).contains("已修复"))
        assertTrue(M6Calib.supported98260("6.6.118-android15").contains("△"))
    }

    @Test fun generate99490BuildsAllSeventeenKeys() {
        val base = u("ffffffc008000000")
        val (kern, syms) = kernelAndSyms(base)
        val (text, why) = M6Calib.generate99490(g84, kern, syms, base, template())
        assertNotNull("generate99490 返回 null: " + why, text)
        assertTrue("摘要不含 17 键: " + why, why.contains("17 键"))
        val kv = M6Calib.parseKv(text!!)
        assertEquals(17, kv.size)
        assertEquals(g84, kv["release"])
        assertEquals("0xffffffc00a67c310", kv["uhid_hid_driver"])
        assertEquals("0xffffffc008ac7c1c", kv["worker_link"])
        assertEquals("0xffffffc0090421c8,0xffffffc0090421c8", kv["hid_sites"])
        assertEquals("0x1004", kv["cred_site_low21"])
        assertEquals("0x3004", kv["avc_node_site_low21"])
    }

    @Test fun generate99490FailsWithoutTemplate() {
        val base = u("ffffffc008000000")
        val (kern, syms) = kernelAndSyms(base)
        val (text, why) = M6Calib.generate99490(g84, kern, syms, base, null)
        assertNull(text)
        assertTrue(why.contains("缺项"))
        assertTrue(why.contains("hid_sites"))
    }

    @Test fun storeReleaseInAcceptsJsonAndKv() {
        assertEquals(g84, M6ProfileStore.releaseIn(("{\"release\" : \"" + g84 + "\"}").toByteArray()))
        assertEquals(geea, M6ProfileStore.releaseIn(("release=" + geea + "\nfoo=bar").toByteArray()))
        assertNull(M6ProfileStore.releaseIn("no release here".toByteArray()))
    }

    /** 完整锚点镜像：在基础镜像上追加 hid/wacom/data/skb 分配锚点 + avc_cache 符号。 */
    private fun kernelAndSymsFull(base: Long): Pair<ByteArray, Map<String, Long>> {
        val (small, baseSyms) = kernelAndSyms(base)
        val kern = ByteArray(0x20000)
        System.arraycopy(small, 0, kern, 0, small.size)
        fun bl(off: Int, targetOff: Int) {
            val imm = ((targetOff - off) / 4) and 0x03FFFFFF
            val w = 0x94000000.toInt() or imm
            kern[off] = (w and 0xFF).toByte()
            kern[off + 1] = ((w shr 8) and 0xFF).toByte()
            kern[off + 2] = ((w shr 16) and 0xFF).toByte()
            kern[off + 3] = ((w shr 24) and 0xFF).toByte()
        }
        bl(0x5000, 0x2000) // hid_allocate_device -> kmem_cache_alloc
        bl(0x6000, 0x2000) // wacom_probe -> devm_kmalloc
        bl(0x7000, 0x2000) // wacom_parse_and_register -> kmem_cache_alloc
        bl(0x8000, 0x9000) // sock_alloc_send_pskb -> alloc_skb
        val syms = LinkedHashMap(baseSyms)
        syms["hid_allocate_device"] = base + 0x5000
        syms["wacom_probe"] = base + 0x6000
        syms["wacom_parse_and_register"] = base + 0x7000
        syms["sock_alloc_send_pskb"] = base + 0x8000
        syms["devm_kmalloc"] = base + 0x2000
        syms["alloc_skb"] = base + 0x9000
        syms["avc_cache"] = base + 0xa000
        return kern to syms
    }

    @Test fun generate99490AdaptsSixTwelveLayoutDynamically() {
        val base = u("ffffffc008000000")
        val (kern, syms) = kernelAndSymsFull(base)
        val (text, why) = M6Calib.generate99490("6.12.20-android15-gabcdef1234", kern, syms, base, template())
        assertNotNull("generate99490 返回 null: " + why, text)
        assertTrue("摘要不含 6.12: " + why, why.contains("6.12"))
        assertTrue("摘要不含 17 键: " + why, why.contains("17 键"))
        assertTrue("摘要不含 5/6 现算: " + why, why.contains("现算站点 5/6"))
        val kv = M6Calib.parseKv(text!!)
        assertEquals(17, kv.size)
        assertEquals("0xffffffc008005004,0xffffffc008005004", kv["hid_sites"])
        assertEquals("0xffffffc008006004", kv["wacom_sites"])
        assertEquals("0xffffffc008007004,0xffffffc008007004", kv["data_sites"])
        assertEquals("0xffffffc008008004", kv["skb_site"])
        assertEquals("0xffffffc00800a000", kv["selinux_avc"])
        assertEquals("0xffffffc009669b61", kv["wacom_hid_str"])
    }

    @Test fun generate99490AdaptsSixSixLayoutDynamically() {
        val base = u("ffffffc008000000")
        val (kern, syms) = kernelAndSymsFull(base)
        val (text, why) = M6Calib.generate99490("6.6.118-android15-gabcdef1234", kern, syms, base, template())
        assertNotNull("generate99490 返回 null: " + why, text)
        assertTrue("摘要不含 6.6: " + why, why.contains("6.6"))
        assertTrue("摘要不含 17 键: " + why, why.contains("17 键"))
        val kv = M6Calib.parseKv(text!!)
        assertEquals(17, kv.size)
        assertEquals("0xffffffc008005004,0xffffffc008005004", kv["hid_sites"])
        assertEquals("0xffffffc00800a000", kv["selinux_avc"])
    }

    @Test fun generate99490FallsBackToTemplateWhenAnchorsMissing() {
        val base = u("ffffffc008000000")
        val (kern, syms) = kernelAndSyms(base)
        val (text, why) = M6Calib.generate99490("6.12.20-android15-gabcdef1234", kern, syms, base, template())
        assertNotNull("generate99490 返回 null: " + why, text)
        assertTrue("摘要不含 0/6: " + why, why.contains("现算站点 0/6"))
        assertTrue("摘要不含继承模板: " + why, why.contains("继承模板"))
        val kv = M6Calib.parseKv(text!!)
        assertEquals(17, kv.size)
        assertEquals("0xffffffc0090421c8,0xffffffc0090421c8", kv["hid_sites"])
        assertEquals("0xffffffc008af97e4", kv["wacom_sites"])
        assertEquals("0xffffffc008afb914,0xffffffc008afb914", kv["data_sites"])
        assertEquals("0xffffffc0080c9ee0", kv["skb_site"])
        assertEquals("0xffffffc00a849b88", kv["selinux_avc"])
        assertEquals("0xffffffc009669b61", kv["wacom_hid_str"])
    }
}
