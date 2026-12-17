package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 9.586：链结果三层判定（root / 管理器注册 / 模块）不许再互相串。 */
class ChainVerdictTest {

    @Test
    fun moduleLiveAloneIsNotRoot() {
        val l = ChainVerdict.parse("OK ok=1 uid=0 ksud=1 root=0 mgr=unverified what=module_live")
        assertTrue(l.ok)
        assertFalse(l.root)
        assertFalse(l.mgr)
        assertEquals("unverified", l.mgrState)
    }

    @Test
    fun rootCapsWithUnverifiedManager() {
        val l = ChainVerdict.parse("OK ok=1 uid=0 ksud=1 root=1 mgr=unverified what=root_caps+ksu")
        assertTrue(l.root)
        assertFalse(l.mgr)
        assertEquals("uid0 已拿到；管理器注册 unverified", ChainVerdict.describe(l))
    }

    @Test
    fun registeredManager() {
        val l = ChainVerdict.parse("OK root=1 mgr=registered via=ksu_stage")
        assertTrue(l.root)
        assertTrue(l.mgr)
        assertEquals("uid0 + 管理器已注册", ChainVerdict.describe(l))
    }

    @Test
    fun rootStageFailureIsNotOk() {
        val l = ChainVerdict.parse("FAIL why=root_stage rc=1 ready=0")
        assertFalse(l.ok)
        assertFalse(l.root)
        assertEquals("root_stage", l.why)
    }

    @Test
    fun legacyAlreadyRootStillImpliesRootButNotManager() {
        val l = ChainVerdict.parse("OK via=ek99491tracefsraw_already_root")
        assertTrue(l.root)
        assertFalse(l.mgr)
    }

    @Test
    fun unknownKmiRejected() {
        assertFalse(Ek99491TracefsRaw.supports("6.6.127-android15-11-g893e"))
    }
}
