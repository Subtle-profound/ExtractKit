package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * m01283③④：失败文案必須说清哪一步、为何失败；
 * 不允许把链自己的 R* 码压成一句通用失败语。
 */
class FailureTextTest {

    @Test
    fun `53361 R code is translated with its why token`() {
        val t = chainFailureText("EK53361_R13", "ek53361 verdict: R13 ok=0 why=payload_tampered")
        assertTrue("R13 没翻成人话: $t", t.contains("sha256"))
        assertTrue("why 没带上: $t", t.contains("链文件字节被改"))
        assertTrue("落到了通用串: $t", !t.startsWith("EK-53361 链失败"))
    }

    @Test
    fun `53361 same code different why says different things`() {
        val busy = chainFailureText("EK53361_R12", "ek53361 verdict: R12 ok=0 why=busy_another_run")
        val lock = chainFailureText("EK53361_R12", "ek53361 verdict: R12 ok=0 why=lock_unavailable")
        assertTrue(busy.contains("另一次运行"))
        assertTrue(lock.contains("脚本锁"))
        assertTrue("R12 两个 why 没分开", busy != lock)
    }

    @Test
    fun `unknown 53361 code never falls back to a generic sentence`() {
        val t = chainFailureText("EK53361_R99", "")
        assertTrue(t.contains("R99"))
    }

    @Test
    fun `module not registered and unreadable proc modules stay distinct`() {
        assertTrue(managerNotRegisteredText().contains("uid=0"))
        assertTrue(moduleUnknownText().contains("不等于未注册"))
        assertEquals(false, managerNotRegisteredText() == moduleUnknownText())
    }
}
