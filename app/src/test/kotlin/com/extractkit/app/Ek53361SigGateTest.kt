package com.extractkit.app

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.508（用户 m18095 批准）：EK-53361 的模块装载改成「先判定签名策略，再决定装不装」。
 *
 * 事故背景：6.1.157-android14-11-g19a495a97bff 上 finit_module 直接返回 EKEYREJECTED
 * （os error 129），旧脚本却是先无条件撞一次、失败后才回头看 sig_enforce，
 * 还照样去跑三次 late-load（每次 90s）。这里钉住新阶梯的关键片段与先后顺序，
 * 免得以后重构又把顺序改回去。
 */
class Ek53361SigGateTest {

    private fun post(): String =
        listOf(
            "src/main/assets/payload/ek53361/ek53361_post.sh",
            "app/src/main/assets/payload/ek53361/ek53361_post.sh",
        ).map { File(it) }.firstOrNull { it.isFile }?.readText()
            ?: error("找不到 assets/payload/ek53361/ek53361_post.sh，cwd=" + File(".").absolutePath)

    @Test
    fun readsModuleSignaturePolicyWithPermissionsAndLockdown() {
        val sh = post()
        assertTrue("没有读 sig_enforce 参数", sh.contains("SIG_PARAM=/sys/module/module/parameters/sig_enforce"))
        assertTrue("没有记录参数权限位", sh.contains("EK53361_SIG_MODE="))
        assertTrue("没有把判定结论单独打出来", sh.contains("EK53361_SIG_STATE="))
        assertTrue("没有读 lockdown", sh.contains("EK53361_LOCKDOWN="))
        // 判定必须在真正装载之前：SIG_STATE 的赋值行要早于 loadko 调用。
        val stateAt = sh.indexOf("EK53361_SIG_STATE=")
        val loadAt = sh.indexOf("\"\$ENGINE\" loadko")
        assertTrue("找不到 loadko 调用点", loadAt > 0)
        assertTrue("签名判定没有排在 loadko 之前", stateAt in 1 until loadAt)
    }

    @Test
    fun sigForceStopsBeforeTouchingTheModule() {
        val sh = post()
        assertTrue("没有 force 短路标记", sh.contains("EK53361_SIGN_FORCE=1"))
        assertTrue("没有 lockdown 短路标记", sh.contains("EK53361_SIGN_LOCKDOWN=1"))
        assertTrue("短路分支没有跳过装载的日志", sh.contains("skipped_sig_"))
        assertTrue("没有 sig_force_no_lkm 原因码", sh.contains("FAIL_WHY=sig_force_no_lkm"))
        val shortAt = sh.indexOf("FAIL_WHY=sig_force_no_lkm")
        val loadAt = sh.indexOf("\"\$ENGINE\" loadko")
        assertTrue("sig_force 的短路写在 loadko 之后，等于没短路", shortAt in 1 until loadAt)
    }

    @Test
    fun toggleableTurnsTheKnobOffBeforeLoading() {
        val sh = post()
        assertTrue("没有先关 sig_enforce 再装", sh.contains("> \"\$SIG_PARAM\" 2>/dev/null; then"))
        assertTrue("没有读回校验", sh.contains("EK53361_SIG_TOGGLE=off_ok"))
        val offAt = sh.indexOf("EK53361_SIG_ENF_OFF=")
        val loadAt = sh.indexOf("\"\$ENGINE\" loadko")
        assertTrue("关不掉的处理不在装载之前", offAt in 1 until loadAt)
    }

    @Test
    fun ekeyRejectedIsClassifiedInsteadOfRetriedBlindly() {
        val sh = post()
        assertTrue("没有识别 EKEYREJECTED", sh.contains("os error 129"))
        assertTrue("放行后仍被拒没有归因为 lockdown", sh.contains("FAIL_WHY=lockdown_module_sig"))
        assertTrue("其它 errno 没有单独原因码", sh.contains("FAIL_WHY=sig_rejected_by_kernel"))
        assertTrue("原因码没有带进 KSU_WHY", sh.contains("EK53361_KSU_WHY="))
        assertTrue("原因码没有拼进 KSU_RESULT 行", sh.contains("why=\$FAIL_WHY"))
    }

    @Test
    fun lateLoadIsSkippedWhenSignatureIsTheBlocker() {
        val sh = post()
        val gate = "[ -z \"\$FAIL_WHY\" ] && [ -x \"\$KSUD\" ]"
        assertTrue("late-load 没有用 FAIL_WHY 做前置闸", sh.contains(gate))
        val gateAt = sh.indexOf(gate)
        val llAt = sh.indexOf("late-load --kmi")
        assertTrue("late-load 调用点找不到", llAt > 0)
        assertTrue("late-load 仍在闸门之前执行", gateAt in 1 until llAt)
        assertFalse("装载失败后不该再无条件重试 late-load", sh.contains("EK53361_LL_RETRY"))
    }

    /**
     * 9.509（用户 m18302）：force 的时候先用 53361 的数据引用原语把 sig_enforce 清零。
     * 只钉结构与顺序：原语引擎（LingRoot 的 exp53361）必须在 loadko 之前、必须带锚点、
     * 失败要落到单独的原因码，而不是又悄悄变成「空跑 late-load」。
     */
    @Test
    fun sigForceFirstTriesTheDataRefPrimitive() {
        val sh = post()
        assertTrue("没有调用原语引擎", sh.contains("\"\$D/EK-53361-SIG\""))
        assertTrue("没有 sig_enforce target", sh.contains("--target sig_enforce"))
        assertTrue("没有从 profile 取锚点", sh.contains("s/^sig_enforce_link=//p"))
        assertTrue("没有读回确认", sh.contains("EK53361_SIG_ENF_AFTER_PRIM="))
        assertTrue("失败没有单独原因码", sh.contains("FAIL_WHY=sig_primitive_failed"))
        val primAt = sh.indexOf("EK53361_SIG_PRIM_BEGIN")
        val loadAt = sh.indexOf("\"\$ENGINE\" loadko")
        assertTrue("原语必须在 loadko 之前", primAt in 1 until loadAt)
        // 没有锚点就必须跳过，不能盲写
        assertTrue("没锚点没有跳过", sh.contains("EK53361_SIG_PRIM=no_anchor"))
    }

    /**
     * 9.510（用户 m18474）+ 9.511（用户 m18569）+ 9.512（用户 m18886）：模块版本必须跟选中的管理器一致 ——
     * ko 只从管理器 .so 抽，随包 per-KMI ko 已整包删除；抽出来的 ko 必须先过 KMI 自检；
     * 且抽取函数的唯一 stdout 必须是路径（进度走 logf，否则被 $() 捕获成多行、整条抽取判失败）。
     */
    @Test
    fun managerKoIsPreferredButKmiGuarded() {
        val sh = post()
        assertTrue("没有管理器优先标记", sh.contains("KO_SRC=manager"))
        assertTrue("随包 ko 分支没删干净", !sh.contains("KO_SRC=bundled") && !sh.contains("KO_BUNDLE"))
        assertTrue("旧 manager.ko 复用分支没删干净", !sh.contains("KO_SRC=reuse") && !sh.contains("\$D/manager.ko"))
        assertTrue("没有 KMI 自检", sh.contains("EK53361_KO_MGR_REJECT=1"))
        assertTrue("没有读 vermagic", sh.contains("vermagic=[0-9][0-9]*"))
        val mgrAt = sh.indexOf("CAND=\$(extract_mgr_ko")
        assertTrue("找不到管理器抽取点", mgrAt > 0)

        val fnAt = sh.indexOf("extract_mgr_ko() {")
        val fnEnd = sh.indexOf("\n}\n", fnAt)
        assertTrue("找不到抽取函数", fnAt > 0 && fnEnd > fnAt)
        val body = sh.substring(fnAt, fnEnd)
        assertTrue("抽取函数还在用 say（stdout 会被当成路径）", !body.contains("say \""))
        assertTrue("抽取函数没有 logf", body.contains("logf "))

        assertTrue("ko 缺失没有单独原因码", sh.contains("FAIL_WHY=ko_missing"))
        assertTrue("KMI 兜底还在硬写 android16", !sh.contains("KMI=android16-6.12"))
        assertTrue("没有 SDK 映射兜底", sh.contains("ro.build.version.sdk"))
        assertTrue("没有拆分 KSU_KMI", sh.contains("KSU_KMI="))
        assertTrue("late-load 还在用旧变量", !sh.contains("--kmi \"\$KMI\""))
    }

    /**
     * 9.533：模块名不再写死。
     *
     * KowSU / 自家构建可能把模块改成 ksu / kernelsu_lkm；写死 "^kernelsu " 判活会永远报
     * 「没装」，于是 finish() 的 OK 判据永远为 0、管理器也永远不被拉起。
     * 判据必须走 KON（profile 的 ksu_module_name，缺省 kernelsu），且三处判活全部接上。
     */
    @Test
    fun moduleNameComesFromProfileInsteadOfBeingHardcoded() {
        val sh = post()
        assertTrue("没有 KON 占位符", sh.contains("KON=__KON__"))
        assertTrue("没有从 profile 读 ksu_module_name", sh.contains("s/^ksu_module_name=//p"))
        assertTrue("没有剥 .ko 后缀", sh.contains("KON=" + "\${KON%.ko}"))
        assertTrue("没有缺省值", sh.contains("|| KON=kernelsu"))
        // 9.7xx（审查 G1-03）：KON 来自可写 profile，所以 1) 只接受 [A-Za-z0-9_]，2) 判活一律走
        //   grep -F（固定串），绝不让模块名当正则用 —— 否则 ksu_module_name=.* 会让计数匹配全部模块。
        assertTrue("缺少模块名白名单", sh.contains("*[!A-Za-z0-9_]*)"))
        assertTrue("finish 判活没接 KON", sh.contains("grep -Fxc -- \"\$KON\""))
        assertTrue("module_live 没接 KON", sh.contains("grep -Fqx -- \"\$KON\""))
        assertTrue("parameters 目录没接 KON", sh.contains("/sys/module/\$KON/parameters"))
        assertFalse("模块名仍在当正则用", sh.contains("grep -cx \"\$KON\""))
        assertFalse("模块名仍在当正则用", sh.contains("grep -qx \"\$KON\""))
        assertFalse("仍写死 grep -cx kernelsu", sh.contains("grep -cx kernelsu"))
        assertFalse("仍写死 grep -qx kernelsu", sh.contains("grep -qx kernelsu"))
        assertFalse("仍写死 /sys/module/kernelsu/parameters", sh.contains("/sys/module/kernelsu/parameters"))
    }
}
