package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 53361 候选生成的收紧语义：只允许同 KMI 的内置精确模板，不再跨 KMI 借最近模板。 */
class Ek53361FallbackTest {
    @Test fun onlyExactBundledKmiSelectsTemplate() {
        assertEquals("6.1", Ek53361Gen.templateKey("6.1"))
        assertEquals("6.6", Ek53361Gen.templateKey("6.6"))
        assertEquals("6.12", Ek53361Gen.templateKey("6.12"))
        assertTrue(Ek53361Gen.supports("6.1"))
        assertTrue(Ek53361Gen.supports("6.6"))
        assertTrue(Ek53361Gen.supports("6.12"))
        // 不再有「最近的随包模板」：跨 KMI 一律拒绝。
        assertNull(Ek53361Gen.templateKey("5.15"))
        assertNull(Ek53361Gen.templateKey("5.10"))
        assertNull(Ek53361Gen.templateKey("7.2"))
        assertNull(Ek53361Gen.templateKey("6.10"))
        assertNull(Ek53361Gen.templateKey("6.18"))
        assertNull(Ek53361Gen.templateKey("6.6.118-android15"))
        assertNull(Ek53361Gen.templateKey("not-a-release"))
        assertFalse(Ek53361Gen.supports("5.15"))
        assertFalse(Ek53361Gen.supports("7.2"))
        assertFalse(Ek53361Gen.supports("not-a-release"))
    }

    private val syms = listOf(
        "uhid_device_add_worker 0xffffffc080000000",
        "selinux_state 0xffffffc080001000",
        "prepare_creds 0xffffffc080002000",
        "sock_alloc_send_pskb 0xffffffc080003000",
        "core_pattern 0xffffffc080004000",
        "__arm64_sys_ni_syscall 0xffffffc080004800",
    ).joinToString("\n")

    private val tpl = listOf(
        "release=6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
        "token=g554929766a0d",
        "worker_cfi_link=0xaaaaaaaa",
        "selinux_link=0xbbbbbbbb",
        "cred_alloc_link=0xcccccccc",
        "skbdata_link=0xdddddddd",
        "target_link=0xeeeeeeee",
        "cred_uid_off=0x4",
    ).joinToString("\n") + "\n"

    @Test fun crossKmiCandidateGenerationIsRejected() {
        // 5.15 借 6.1、7.x 借 6.12：都拒绝生成。
        assertNull(Ek53361Gen.renderCandidate("5.15.200-android13-8-g000000000000", "5.15", syms) { tpl })
        assertNull(Ek53361Gen.renderCandidate("7.2.0-android16-1-g000000000000", "7.2", syms) { tpl })
        // 声称有模板但 kernel 的 KMI 不一致：同样拒绝。
        assertNull(Ek53361Gen.renderCandidate("6.1.157-android14-11-g000000000000", "6.6", syms) { tpl })
        assertNull(Ek53361Gen.renderCandidate("", "6.6", syms) { tpl })
        // 模板加载器根本不应被跨 KMI 请求调到。
        var loads = 0
        assertNull(Ek53361Gen.renderCandidate("5.15.200", "5.15", syms) { loads++; tpl })
        assertEquals(0, loads)
    }

    @Test fun sameKmiCandidateIsExplicitlyUnverifiedInheritedTemplate() {
        val kernel = "6.6.200-android15-8-g000000000000"
        val out = Ek53361Gen.renderCandidate(kernel, "6.6", syms) { tpl }
        assertNotNull(out)
        out!!
        assertTrue(out.contains("EK53361_CANDIDATE=1"))
        assertTrue(out.contains(Ek53361Table.CANDIDATE_STATUS))
        assertTrue(out.contains("结构偏移继承同 KMI（6.6）模板 ek53361-g554929766a0d.profile"))
        assertTrue(out.contains("不计为已支持"))
        assertTrue(out.contains("未真机验证"))
        // 模板的结构偏移原样继承，只替换地址/版本/token。
        assertTrue(out.contains("cred_uid_off=0x4"))
        assertTrue(out.contains("worker_cfi_link=0xffffffc080000000"))
        assertTrue(out.contains("target_link=0xffffffc0800040f4"))
        assertTrue(out.contains("release=$kernel"))
        assertFalse(out.lines().any { it.startsWith("release=") && it.contains("6.6.118-android15") })
    }

    private fun putBl(image: ByteArray, base: Long, pc: Long, target: Long) {
        val delta = (target - pc) shr 2
        val w = 0x94000000L or (delta and 0x03FFFFFFL)
        val o = (pc - base).toInt()
        image[o] = w.toByte(); image[o + 1] = (w shr 8).toByte()
        image[o + 2] = (w shr 16).toByte(); image[o + 3] = (w shr 24).toByte()
    }

    @Test fun dynamicAnchorsPickAllocatorCallReturnNotEarlierBlSites() {
        val base: Long = 0xffffffc080000000uL.toLong()
        val image = ByteArray(0x20000)
        val prep = base + 0x1000
        val sock = base + 0x5000
        val wait = base + 0xA000
        val credAlloc = base + 0x9000
        val skbAlloc = base + 0xB000
        putBl(image, base, prep + 0x1c, credAlloc)
        putBl(image, base, sock + 0x7c, wait)          // earlier unrelated call
        putBl(image, base, sock + 0x220, skbAlloc)     // real alloc site (g893 layout)
        putBl(image, base, sock + 0x240, skbAlloc)     // later duplicate must not win
        val syms = mapOf(
            "prepare_creds" to prep, "sock_alloc_send_pskb" to sock,
            "kmem_cache_alloc" to credAlloc, "alloc_skb_with_frags" to skbAlloc, "finish_wait" to wait,
        )
        val (c, s) = Ek53361Gen.dynAnchors(image, base, syms)
        assertEquals(prep + 0x20, c)
        assertEquals(sock + 0x224, s)
    }

    @Test fun bundledG893AndGa812UseActualBlReturnAddresses() {
        val dir = "src/main/assets/payload/ek53361/profiles"
        val g893 = java.io.File(dir, "ek53361-g893e848657cc.profile").readText()
        val ga812 = java.io.File(dir, "ek53361-ga812a1946391.profile").readText()
        // g893: prepare_creds+0x1c BL return +0x20; sock_alloc_send_pskb+0x220 BL return +0x224.
        assertTrue(g893.contains("cred_alloc_link=0xffffffc0800e565c\n"))
        assertTrue(g893.contains("skbdata_link=0xffffffc080e09c44\n"))
        // ga812: prepare_creds+0x1c BL return +0x20; sock_alloc_send_pskb+0x74 BL return +0x78.
        assertTrue(ga812.contains("cred_alloc_link=0xffffffc08023870c\n"))
        assertTrue(ga812.contains("skbdata_link=0xffffffc080139128\n"))
        for (p in listOf(g893, ga812)) {
            assertFalse(p.contains("cred_alloc_link=0x0\n") || p.contains("skbdata_link=0x0\n"))
            assertTrue(p.contains("cred_fsuid_off=0x34\n") && p.contains("cred_caps_off=0x44\n"))
        }
    }
}