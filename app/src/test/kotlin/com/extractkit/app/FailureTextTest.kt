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
    fun `status bar keeps the short word and the long sentence goes to the log`() {
        // m02414：状态栏只显示「注册管理器失败」这类最短词，长句只进日志。
        assertEquals("注册管理器失败", managerNotRegisteredText())
        assertEquals("无法确认注册", moduleUnknownText())
        assertTrue(managerNotRegisteredDetail().contains("uid=0"))
        assertTrue(moduleUnknownDetail().contains("不等于未注册"))
        assertTrue(managerNotRegisteredText() != moduleUnknownText())
        assertTrue(managerNotRegisteredText().length <= 8)
        assertTrue(moduleUnknownText().length <= 8)
    }

    @Test
    fun `every stage gets a short headline that is not the long sentence`() {
        assertEquals("链路中断", failHeadline("CHAIN_STOP:check_uid0"))
        assertEquals("注册管理器失败", failHeadline("EK99235_KSU_INSTALL_FAILED"))
        assertEquals("脚本锁被占", failHeadline("EK53361_R12"))
        assertEquals("缺偏移数据", failHeadline("NO_CFG"))
        // 兜底也不能是空串，更不能把英文细节搬上状态栏。
        assertEquals("链路失败", failHeadline("WHATEVER_UNKNOWN"))
        assertTrue(failHeadline("EK53361_R13").length <= 8)
    }
}
