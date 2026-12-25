package com.extractkit.app

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 统一 finalizer 的成功政策（9.761）：
 * - uid=0 是提权硬门槛；SELinux Permissive 仅为可选窗口（部分链路全程 enforcing=1）。
 * - 管理器是否成功按架构正向证据：实时 /proc/modules 模块存活 OR 本轮 ksu ready。
 *   kopatch/lateload 的 appid 绑定强证据继续保留，但没有绑定文案不否决已存活模块。
 */
class FinalizerSuccessPolicyTest {
    private val sh: String = File("src/main/assets/stage/ek_finalize.sh").readText(Charsets.UTF_8)

    @Test fun permissiveIsOptionalButRootIsStillMandatory() {
        assertTrue(sh.contains("[ \"\$_uid\" = 0 ] || fail not_root 3"))
        assertTrue(sh.contains("case \"\$_e\" in 0|1) ;; *) fail enforce_unreadable 11 ;; esac"))
        assertFalse("不得把 enforce=0 作为唯一放行条件", sh.contains("[ \"\$_e\" = 0 ] || fail not_permissive"))
        assertTrue(sh.contains("precheck ok uid=0 enforce=\$_e (permissive optional)"))
        assertTrue("全程 enforcing 时恢复出口只回读确认 1，不写失败", sh.contains("if [ \"\$_e\" != 1 ]; then"))
    }

    @Test fun moduleLiveFromProcModulesIsAnIndependentAcceptancePath() {
        assertTrue(sh.contains("module_live_now() {\n  grep -q \"^\$KON \" /proc/modules 2>/dev/null\n}"))
        // kopatch 装载后必须同时有装载器 MODULE_LIVE=1 与独立 /proc/modules 回读。
        assertTrue(sh.contains("case \"\$LOUT\" in *MODULE_LIVE=1*) module_live_now && KOPATCH_LIVE=1 ;; esac"))
        assertTrue(sh.contains("if [ \"\$KOPATCH_LIVE\" != 1 ]; then fail kload_not_live 10; fi"))
        // stage 失败或没有 appid 绑定证据时，任一模态都以实时模块存活验收；不存活仍失败。
        assertTrue(sh.contains("elif module_live_now; then"))
        assertTrue(sh.contains("PROOF_EV=module_live"))
        assertTrue(sh.contains("fail \"stage_failed_rc_\$RC\" 16"))
        assertTrue(sh.contains("fail register_unverified 17"))
        assertTrue(sh.contains("echo \"EK_FINALIZE=OK mode=\$MODE mgr=\$MGR enforce=1 registered=verified\""))
    }

    @Test fun runnerStopsAtTerminalLineWhileLeavingParkedEngineAlive() {
        val runner = File("src/main/kotlin/com/extractkit/app/Ek97935Runner.kt").readText(Charsets.UTF_8)
        assertTrue(runner.contains("if (line.startsWith(\"EK97935_RESULT=\")) { finished = true; break@loop }"))
        assertTrue(runner.contains("else runCatching { session.close() }"))
        assertTrue(runner.contains("val ok = verdictOk && !timedOut && failWhy.isEmpty()"))
        // RunModel 最终依据两项实时正向证据之一落定。
        val model = File("src/main/kotlin/com/extractkit/app/RunModel.kt").readText(Charsets.UTF_8)
        assertTrue(model.contains("val success = moduleLoaded || markerReady"))
    }
}
