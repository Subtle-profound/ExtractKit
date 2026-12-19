package com.extractkit.app

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.7xx（审查 G1-02 / G2-01）：/data/local/tmp/ek53361 必须是 0777（uid0 子进程没有
 * CAP_DAC_OVERRIDE），于是「App 写进去」到「uid0 exec」之间有一个同域应用可插手的窗口。
 * 修法不是改权限位，而是把期望的 sha256 以字面量渲染进脚本、exec 前逐个比对。
 *
 * 这里钉住两件事：1) 两个脚本确实在执行前校验了它们要 exec 的每一个字节；
 * 2) 渲染时只有真正的 64 位小写 hex 才被写进去，其他情况必须清空占位符 —— 否则脚本会把
 *    字面量 __ENGINE_SHA__ 当期望值，每次运行都 abort。
 */
class Ek53361PinTest {

    private fun asset(rel: String): String =
        listOf(
            "src/main/assets/$rel",
            "app/src/main/assets/$rel",
        ).map { File(it) }.firstOrNull { it.isFile }?.readText()
            ?: error("找不到 assets/$rel，cwd=" + File(".").absolutePath)

    @Test
    fun postPinsEveryBinaryItExecs() {
        val sh = asset("payload/ek53361/ek53361_post.sh")
        assertTrue("没有 pin 实现", sh.contains("PIN_FAIL=0"))
        assertTrue("没有算 sha256", sh.contains("sha256sum \"\$_f\""))
        assertTrue("没有 toybox 回退", sh.contains("toybox sha256sum"))
        assertTrue("没有钉引擎", sh.contains("pin \"__ENGINE_SHA__\" \"\$ENGINE\" engine"))
        assertTrue("没有钉 SIG", sh.contains("pin \"__SIG_SHA__\" \"\$D/EK-53361-SIG\" sig"))
        assertTrue("没有钉 ksud", sh.contains("pin \"__KSUD_SHA__\" \"\$D/ksud\" ksud"))
        assertTrue("不匹配时没有中止", sh.contains("EK53361_PIN_ABORT=1"))
        assertTrue("中止没有走统一出口", sh.contains("FAIL_WHY=payload_tampered"))
        // pin 必须在第一次 exec 之前就跑完：最后一个 pin 调用 < 第一次调用引擎的位置。
        val lastPin = sh.indexOf("pin \"__KSUD_SHA__\"")
        val firstExec = sh.indexOf("\"\$ENGINE\" extractko")
        assertTrue("找不到第一个引擎调用点", firstExec > 0)
        assertTrue("pin 排在第一次 exec 之后", lastPin in 1 until firstExec)
    }

    @Test
    fun chainPinsPostProfileAndEngineBeforeHandoff() {
        val sh = asset("payload/ek53361/ek53361_chain.sh")
        assertTrue("没有 pin 实现", sh.contains("PIN_FAIL=0"))
        assertTrue("没有钉 post.sh", sh.contains("pin \"__POST_SHA__\" \"\$D/post.sh\" post"))
        assertTrue("没有钉 profile", sh.contains("pin \"__PROFILE_SHA__\" \"\$P\" profile"))
        assertTrue("没有钉引擎", sh.contains("pin \"__ENGINE_SHA__\" \"\$E\" engine"))
        assertTrue("不匹配时没有报结果", sh.contains("EK53361_RESULT=R13 ok=0 why=payload_tampered"))
        // 校验必须早于把 post.sh 交给引擎（export EK53361_POST）。
        val lastPin = sh.indexOf("pin \"__ENGINE_SHA__\"")
        val handoff = sh.indexOf("export EK53361_POST=")
        assertTrue("找不到交接点", handoff > 0)
        assertTrue("pin 排在交接之后", lastPin in 1 until handoff)
    }

    @Test
    fun renderWritesHexOrNothingNeverThePlaceholderItself() {
        val tpl = "pin \"__ENGINE_SHA__\" \"\$ENGINE\" engine\npin \"__POST_SHA__\" \"\$D/post.sh\" post\n"
        val hex = "a".repeat(64)
        val good = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.6.118-android15-8", hex, "", "")
        assertTrue("64 位 hex 没有被写入", good.contains("pin \"$hex\" \"\$ENGINE\" engine"))
        val empty = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.6.118-android15-8")
        assertFalse("缺省参数必须清空占位符，否则脚本会把字面量当期望值", empty.contains("__ENGINE_SHA__"))
        val junk = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.6.118-android15-8", "NOTHEX", "", "")
        assertFalse("非 hex 必须被丢弃", junk.contains("NOTHEX"))
        assertFalse("非 hex 也必须清空占位符", junk.contains("__ENGINE_SHA__"))
        val upper = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.6.118-android15-8", hex.uppercase(), "", "")
        assertFalse("大写 hex 也必须被丢弃（脚本侧是小写）", upper.contains(hex.uppercase()))
        val chain = Ek53361.renderChain(tpl, "", "", hex)
        assertTrue("renderChain 没写引擎哈希", chain.contains("pin \"$hex\" \"\$ENGINE\" engine"))
        assertFalse("renderChain 没清空 post 占位符", chain.contains("__POST_SHA__"))
    }

    @Test
    fun managerSoAndKernelPlaceholdersStillWork() {
        val tpl = "MGR=__MGR__\nKSO=__KSU_SO__\nKON=__KON__\nK=__KERNEL__\n"
        val out = Ek53361.renderPost(tpl, "com.sukisu.ultra", "/data/app/x/lib/arm64/libksud.so", "6.6.118-android15-8")
        assertTrue("MGR 没被替换", out.contains("com.sukisu.ultra"))
        assertTrue("KSU_SO 没被替换", out.contains("/data/app/x/lib/arm64/libksud.so"))
        assertFalse("KON 占位符没被替换", out.contains("__KON__"))
        assertFalse("KERNEL 占位符没被替换", out.contains("__KERNEL__"))
        assertTrue(out.contains("6.6.118-android15-8"))
    }

    @Test
    fun selinuxIsRestoredOnEveryExitPath() {
        val sh = asset("payload/ek53361/ek53361_post.sh")
        assertTrue("没有恢复函数", sh.contains("restore_enforcing() {"))
        assertTrue("函数不幂等（被 trap 与显式调用各跑一次会写两遍日志）", sh.contains("[ -n \"\$ENF_DONE\" ] && return 0"))
        assertTrue("没有 EXIT trap", sh.contains("trap 'mgr_pl_restore; restore_enforcing' EXIT"))
        assertTrue("INT/TERM/HUP 没有显式退出", sh.contains("trap 'mgr_pl_restore; restore_enforcing; exit 143' INT TERM HUP"))
        assertTrue("恢复失败没有留证据", sh.contains("EK53361_ENFORCE_RESTORE=0"))
        // 函数与 trap 必须早于任何可能早退的代码；第一个 finish 调用在 EK53361_KSU_START 之后。
        val fnAt = sh.indexOf("restore_enforcing() {")
        val trapAt = sh.indexOf("trap 'mgr_pl_restore; restore_enforcing' EXIT")
        val firstRisk = sh.indexOf("EK53361_KSU_START")
        assertTrue("找不到第一个早退风险点", firstRisk > 0)
        assertTrue("函数没排在早退点之前", fnAt in 1 until firstRisk)
        assertTrue("trap 没排在早退点之前", trapAt in 1 until firstRisk)
        assertTrue("函数必须在 trap 之前定义", fnAt < trapAt)
        // 原来的内联恢复（只在文件尾部执行一次）必须已经搬进函数。
        assertFalse("尾部内联恢复还在", sh.contains("printf '1' > /sys/fs/selinux/enforce 2>/dev/null\nif ["))
        assertTrue("尾部没有再调一次（成功路径日志顺序会变）", sh.contains("restore_enforcing\nfinish"))
    }

    /**
     * 真机 20261218-205848 的根因回归：占位符为空时渲染结果必须仍是一个空参数。
     * 曾经 pin 写成不带引号的 __SIG_SHA__，空串消失 → 参数左移，
     * 于是把 $D/EK-53361-SIG 当期望值、把 sig 当文件，每次运行都 abort。
     */
    @Test
    fun emptyExpectationKeepsItsArgumentSlot() {
        val tpl = "pin \"__SIG_SHA__\" \"\$D/EK-53361-SIG\" sig\n"
        val out = Ek53361.renderPost(tpl, "me.weishu.kernelsu", "", "6.6.118-android15-8")
        assertTrue("空期望值必须仍占一个参数位", out.contains("pin \"\" \"\$D/EK-53361-SIG\" sig"))
        val post = asset("payload/ek53361/ek53361_post.sh")
        assertTrue("post.sh pin 缺 badargs 守卫", post.contains("EK53361_PIN=badargs"))
        val chain = asset("payload/ek53361/ek53361_chain.sh")
        assertTrue("chain.sh pin 缺 badargs 守卫", chain.contains("EK53361_PIN=badargs"))
    }

    /** 第二层误报的回归：post 报 payload_tampered 时 chain 不能再落到 R6 ksud_not_loaded。 */
    @Test
    fun chainMapsPayloadTamperedToR13NotR6() {
        val sh = asset("payload/ek53361/ek53361_chain.sh")
        assertTrue("没有 payload_tampered 分支", sh.contains("payload_tampered)"))
        assertTrue("没有 R13 结论", sh.contains("EK53361_RESULT=R13 ok=0 why=payload_tampered"))
        val caseAt = sh.indexOf("payload_tampered)")
        val r6At = sh.indexOf("EK53361_RESULT=R6 ok=0 why=ksud_not_loaded")
        assertTrue("R6 兜底不见了", r6At > 0)
        assertTrue("payload_tampered 分支必须排在兜底之前", caseAt in 1 until r6At)
    }

    /**
     * 9.692（审计 FINAL §5 / a53361-P0-1）：safegate 把整机置 permissive 后，chain.sh 的早退点
     * （R1/R11/R2/R3/R7/R13/R10/R6/R4/R5）没有任何 uid0 进程能写回 enforcing。chain.sh 是 uid2000，
     * 在这里写 trap 去写 /sys/fs/selinux/enforce 是无效的假动作，所以正确做法是：
     * 1) 本轮真的把 ENF 从非 0 关成 0 才置 ENF_TOUCHED，EXIT trap 覆盖全部出口；
     * 2) 退出时若仍是 0，打一行可判定标记 EK53361_ENFORCE_LEFT_PERMISSIVE=1；
     * 3) App 侧读到标记后兜一次 su -c setenforce 1，并把结果写进失败原因（兜不住就明说）。
     */
    @Test
    fun permissiveLeftBehindIsReportedAndRecovered() {
        val sh = asset("payload/ek53361/ek53361_chain.sh")
        assertTrue("没有 note_enf 函数", sh.contains("note_enf() {"))
        assertTrue("EXIT trap 没带上 note_enf", sh.contains("trap 'rm -rf \"\$LOCK\" 2>/dev/null; note_enf' EXIT"))
        assertTrue("INT/TERM/HUP trap 没带上 note_enf", sh.contains("note_enf; exit 130' INT TERM HUP"))
        assertTrue("没有可判定标记", sh.contains("EK53361_ENFORCE_LEFT_PERMISSIVE=1"))
        assertTrue("没有记录进入时的 ENF", sh.contains("ENF0=\$ENF;"))
        assertTrue("ENF_TOUCHED 的置位条件丢了", sh.contains("if [ \"\$ENF0\" != \"0\" ] && [ \"\$ENF\" = \"0\" ]; then ENF_TOUCHED=1; fi"))
        // 函数与 trap 必须早于第一处 safegate（否则第一轮就漏）。
        val fnAt = sh.indexOf("note_enf() {")
        val trapAt = sh.indexOf("note_enf' EXIT")
        val firstSafegate = sh.indexOf("--safegate 1")
        assertTrue("找不到 safegate 调用点", firstSafegate > 0)
        assertTrue("函数没排在 safegate 之前", fnAt in 1 until firstSafegate)
        assertTrue("trap 没排在 safegate 之前", trapAt in 1 until firstSafegate)
        // 标记只在「退出时仍是 0」时打：先判 1 即返回，不能反过来把正常退出也标成泄漏。
        val guardAt = sh.indexOf("[ \"\$(cat /sys/fs/selinux/enforce 2>/dev/null)\" = \"1\" ] && return 0")
        assertTrue("缺少「已恢复就沉默」的守卫", guardAt > 0)
        assertTrue("守卫必须在打标记之前", guardAt < sh.indexOf("EK53361_ENFORCE_LEFT_PERMISSIVE=1"))
        // App 侧兜底：读到标记才动，且必须如实报告兜不住的情形。
        val kt = listOf(
            "src/main/kotlin/com/extractkit/app/Ek53361.kt",
            "app/src/main/kotlin/com/extractkit/app/Ek53361.kt",
        ).map { File(it) }.firstOrNull { it.isFile }?.readText() ?: error("找不到 Ek53361.kt")
        assertTrue("App 侧没读标记", kt.contains("notes.contains(\"EK53361_ENFORCE_LEFT_PERMISSIVE=1\")"))
        assertTrue("App 侧没兜 setenforce", kt.contains("su -c 'setenforce 1'"))
        assertTrue("兜不住时没有如实说明", kt.contains("App 兜不回来"))
        assertTrue("兜回成功没有写一句", kt.contains("SELinux 已兜回 enforcing"))
    }

    /**
     * 9.692（审计 a53361-P0-2 / P0-3）：
     * 1) 跨轮假结论 —— 旧逻辑只判 post.log 里有没有 `EK53361_POST_START ts=` 这个前缀，
     *    上一轮遗留的 post.log 也满足它，于是旧结论会被当本轮结论。现在必须 ts >= 本轮 TS0。
     * 2) post.sh 里那条 chain2 --attempts 300 的兜底引擎调用原先没有上限，内核不退就永远挂着。
     */
    @Test
    fun postLogIdentityIsBoundToThisRun() {
        val sh = asset("payload/ek53361/ek53361_chain.sh")
        assertTrue("没有 post_is_this_run 实现", sh.contains("post_is_this_run() {"))
        assertTrue("没有取最后一条 POST_START 的 ts", sh.contains("grep -o 'EK53361_POST_START ts=[0-9][0-9]*'"))
        assertTrue("没有与 TS0 比较", sh.contains("[ \"\$_ts\" -ge \"\$TS0\" ]"))
        assertFalse("还在用「前缀存在即本轮」的旧判据", sh.contains("grep -q \"EK53361_POST_START ts=\" \"\$PL\""))
        assertFalse("还在用「前缀存在即本轮」的旧判据（等待循环）", sh.contains("grep -q 'EK53361_POST_START ts=' \"\$D/post.log\""))
        // 两处调用点都必须换成新判据。
        assertTrue("等待循环没换", sh.contains("if [ -r \"\$D/post.log\" ] && post_is_this_run \"\$D/post.log\"; then"))
        assertTrue("结论闸没换", sh.contains("if ! post_is_this_run \"\$PL\"; then"))
        // 函数必须在第一个调用点之前定义（shell 在这里不会因未定义而失败，只会静默返回 127）。
        val fnAt = sh.indexOf("post_is_this_run() {")
        val useAt = sh.indexOf("post_is_this_run \"\$D/post.log\"")
        assertTrue("函数没排在调用点之前", fnAt in 1 until useAt)
        // 引擎兜底调用必须带超时。
        val post = asset("payload/ek53361/ek53361_post.sh")
        assertTrue("兜底 chain2 没有超时", post.contains("/system/bin/timeout 180 \"\$ENGINE\" --profile"))
        assertFalse("兜底 chain2 仍是无上限的裸调用", post.contains("\n  \"\$ENGINE\" --profile \"\$D/EK-53361.profile\" chain2"))
    }

}
