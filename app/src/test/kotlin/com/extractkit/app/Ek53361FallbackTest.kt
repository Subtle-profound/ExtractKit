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
}