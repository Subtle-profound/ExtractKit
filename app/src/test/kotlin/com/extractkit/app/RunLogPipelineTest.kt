package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.673（用户 m07138 第 2/3/4/5 条）的闸门：日志只上关键行、每段 ------- 隔开、
 * 模块最多查三次、推送直接覆盖且只报一行、成功后不再自动拉起管理器。
 * 纯函数部分直接跑；行为钉在源码结构上（与 RunModelTest 同一手法）。
 */
class RunLogPipelineTest {

    private fun main(name: String) =
        java.io.File("src/main/kotlin/com/extractkit/app/" + name).readText()

    @Test
    fun screenKeepsConclusionsAndDropsMechanics() {
        // 丢：命令行、成功结果行、无方括号标记的正文、引擎/链的逐步骤进度。
        assertFalse(LogFmt.visible("\$ uname -r"))
        assertFalse(LogFmt.visible("> exec rc=0 out=1 行"))
        assertFalse(LogFmt.visible("| payload 自己打的普通正文"))
        assertFalse(LogFmt.visible("· device.cfg src=builtin 6.1"))
        assertFalse(LogFmt.visible("   "))
        // 留：失败结果行、方括号标记、段分隔、结论与失败原因。
        assertTrue(LogFmt.visible("> exec rc=255 out=2 行"))
        assertTrue(LogFmt.visible("| [+] ksud module loaded"))
        assertTrue(LogFmt.visible("-------"))
        assertTrue(LogFmt.visible("[① 推送文件]"))
        assertTrue(LogFmt.visible("✓ 推送完毕：8 个文件"))
        assertTrue(LogFmt.visible("! 推送失败：ek-lz4 rc=1 short write"))
        assertTrue(LogFmt.visible("✓ 提权成功：/proc/modules 里有 ksud（本次提权成功）"))
    }

    @Test
    fun phaseDecidesWhicheverDetailLinesAreWorthShowing() {
        // 9.674（m07384 第 2 条）：② 放行引擎自报的选型/诊断进度，①③ 仍是逐步骤噪声。
        assertTrue(LogFmt.visible("· payload: ek-core-uid0", RunPhase.EXEC))
        assertTrue(LogFmt.visible("· profile: ksud kind=uprobe", RunPhase.EXEC))
        assertFalse(LogFmt.visible("· device.cfg src=builtin 6.1", RunPhase.PREPARE))
        assertFalse(LogFmt.visible("· ek53361: 预拷 ksud → /data/local/tmp/x", RunPhase.PREPARE))
        // ③ 只留裁决与失败原因；清场细节与 rc 不上屏（文件里仍有全量）。
        assertTrue(LogFmt.visible("✓ 提权成功：/proc/modules 里有 ksud", RunPhase.CHECK))
        assertTrue(LogFmt.visible("! 安全模式：清场后还剩 2 项", RunPhase.CHECK))
        assertFalse(LogFmt.visible("> exec rc=127 out=1 行", RunPhase.CHECK))
        assertFalse(LogFmt.visible("· cleanup: /data/local/tmp 已清空", RunPhase.CHECK))
    }

    @Test
    fun diskLogStaysCompleteWhileScreenIsFiltered() {
        val src = main("RunModel.kt")
        val log = src.substringAfter("fun log(line: String) {")
            .substringBefore("private var phase")
        val appendAt = log.indexOf("store.append(line)")
        val filterAt = log.indexOf("LogFmt.visible(line, phase)")
        // 先落盘全量、再过滤上屏；顺序反了就等于把命令与 rc 一起丢掉。
        assertTrue(appendAt >= 0)
        assertTrue(filterAt > appendAt)
        assertTrue(log.contains("ringAppend(logs, line, 600)"))
    }

    @Test
    fun everyPhaseIsSeparatedByDashLine() {
        val src = main("RunModel.kt")
        assertEquals("-------", DASH_SEPARATOR)
        val mark = src.substringAfter("private fun markPhase(p: RunPhase) {")
            .substringBefore("private suspend fun moduleObservation")
        // 同一段重复上报不重打分隔；换段才打 ------- 加段名。
        assertTrue(mark.contains("if (cur == p) return"))
        assertTrue(mark.contains("log(DASH_SEPARATOR)"))
        assertTrue(mark.contains("log(\"[\" + p.label + \"]\")"))
        assertTrue(mark.indexOf("log(DASH_SEPARATOR)") < mark.indexOf("log(\"[\" + p.label"))
        // 起跑第一段也走 markPhase，否则第一段没有分隔行。
        val begin = src.substringAfter("private suspend fun beginRun(")
            .substringBefore("private fun runUid0")
        assertTrue(begin.contains("markPhase(RunPhase.PREPARE)"))
        assertFalse(begin.contains("phase = RunPhase.PREPARE"))
    }

    @Test
    fun moduleIsCheckedThreeTimesThenTheRunIsSettled() {
        // 1 秒窗口、500ms 间隔 ⇒ 最多三次探测；成功即以本次提权成功收尾。
        assertEquals(3L, MODULE_WAIT_MS / MODULE_POLL_MS + 1L)
        val src = main("RunModel.kt")
        assertTrue(src.contains("observeKsudModule(waitMs, MODULE_POLL_MS)"))
        assertTrue(src.contains("waitMs: Long = MODULE_WAIT_MS,"))
        // 用户第 5 条：成功后不再自动拉起管理器 —— 整条 openManager 通路都不许回来。
        assertFalse(src.contains("openManager"))
        val ui = main("GlassMainActivity.kt")
        assertFalse(ui.contains("model.openManager"))
        // 用户第 1 条：开始钮固定长胶囊、日志钮固定圆钮，授权不再决定形状。
        assertFalse(ui.contains("shizukuReady"))
        assertFalse(ui.contains("onShizukuMissing"))
    }

    @Test
    fun everyPushGoesThroughPushFile() {
        val src = main("ExtractEngine.kt")
        // 9.688：98260 的 deploy()（批量推送 + 计数 + 复核）整段下架，引擎不再自带推送汇总。
        assertFalse(src.contains("fun deploy("))
        assertFalse(src.contains("up to date (sha256 + exec ok)"))
        assertFalse(src.contains("fun ensureExecutable("))
        assertFalse(src.contains("推送完毕"))
        // 引擎侧剩下的四条自推路径仍然只走 Shell.pushFile，且都带显式 executable 意图。
        assertEquals("引擎侧四处 pushFile", 4, Regex(Regex.escape("Shell.pushFile(dest, bytes")).findAll(src).count())
        assertTrue(src.contains("Shell.pushFile(dest, bytes, executable = false)"))
        assertTrue(src.contains("Shell.pushFile(dest, bytes, executable = true)"))
        // 三条自推路径（53361 / 99235 / 模块脚本）同样只走 pushFile。
        // 9.693（审计 L-11）：三条自推路径改走 Shell.ensureFiles —— 设备侧 size+sha256+执行位
        // 全等的文件直接跳过，只有不一致的才落到 pushFile（Shell.ensureFiles 内部唯一出口）。
        assertTrue(main("Ek53361.kt").contains("Shell.ensureFiles(pushes)"))
        assertTrue(main("Ek99235.kt").contains("Shell.ensureFiles(pushes)"))
        assertTrue(main("Ek143204.kt").contains("Shell.ensureFiles(pushes)"))
        assertTrue(main("Shell.kt").contains("val (rc, out) = pushFile(path, bytes, execBit)"))
        // 目录不再整棵删空：否则每次都要重推 1 MB 级载荷。
        assertFalse(main("Ek53361.kt").contains("rm -rf \$DIR"))
        assertFalse(main("Ek99235.kt").contains("rm -rf \$DIR"))
        assertFalse(main("Ek143204.kt").contains("rm -rf \$DIR"))
        assertTrue(main("ManagerAudit.kt").contains("Shell.pushFile(SCRIPT, stageBytes, executable = true)"))
        assertTrue(main("ManagerAudit.kt").contains("Shell.pushFile(FINALIZE_SCRIPT, finBytes, executable = true)"))
        assertFalse(main("Ek53361.kt").contains("pushVerified"))
        assertFalse(main("Ek99235.kt").contains("pushVerified"))
        assertFalse(main("ManagerAudit.kt").contains("pushVerified"))
    }

    @Test
    fun chainHeaderIsOneLineWithKernelAndManager() {
        // 9.674（m07384 第 3 条）：preflight 头行整行删掉；链头三行合一，中点行不再单占。
        val src = main("RunModel.kt")
        assertFalse(src.contains("== 门口 == 预检"))
        assertFalse(src.contains("log(\"· manager: \" + managerPkg)"))
        assertFalse(src.contains("log(\"· kernel: \" + kernel)"))
        assertTrue(src.contains("==== start: EK-99235"))
        assertTrue(src.contains("==== start: EK-53361"))
        assertTrue("9.688：98260 下架后末支链头是 99491", src.contains("==== start: EK-99491（tracefs → uid0 → ksu）"))
        // ① 段必须有一行可见结果，否则成功链的 ① 只剩链头。
        assertTrue(main("Ek99235.kt").contains("log(\"✓ 就位：\" + pushes.size"))
        assertTrue(main("Ek53361.kt").contains("log(\"✓ 就位：\" +"))
    }

    @Test
    fun detailTailIsNotPastedTwice() {
        // 9.674：链把 stdout 尾巴再贴一遍时，② 里已流过的行不再落第二遍。
        val src = main("RunModel.kt")
        // 9.682：第五条链（EK-143204）同样只把 detail 交 logDetail，计数 3 → 4。
        assertEquals(5, Regex(Regex.escape("logDetail(outcome.detail)")).findAll(src).count())
        assertFalse(src.contains("log(outcome.detail)"))
        assertTrue(src.contains("private fun logDetail(detail: String) {"))
        assertTrue(src.contains("seenThisRun.contains(t)"))
        assertTrue(src.contains("seenThisRun.clear()"))
    }

    @Test
    fun cleanupWipesTheWholeTmpDir() {
        // 9.674（m07429）：不管是不是本软件写的，整个 /data/local/tmp 都要清空。
        val src = main("RunModel.kt")
        val body = src.substringAfter("private suspend fun cleanupTmpAfterRoot()")
            .substringBefore("/** 门口判据通过后要跑的那条链")
        assertTrue(body.contains("val owned = listOf(").not())
        assertTrue(body.contains("/data/local/tmp/*"))
        assertTrue(body.contains("/data/local/tmp/.[!.]*"))
        assertTrue(body.contains("/data/local/tmp/..?*"))
        // 计数只用 sh 内建：设备上 ls/wc 未必在 PATH（9.673 真机出现过 rc=127 的命令不存在）。
        assertTrue(body.contains("for f in /data/local/tmp/*"))
        assertTrue(body.contains("EK_LEFT="))
        assertFalse(body.contains("| wc -l"))
        // 清场成功行是进度行（③ 不上屏），只剩非 0 与失败才明确报出来。
        assertTrue(body.contains("· cleanup: /data/local/tmp 已清空"))
        assertTrue(body.contains("! 安全模式：清场后"))
    }

    @Test
    fun exportSharesTheFullDiskLogNotTheFilteredRing() {
        // 9.674（m07384 第 1 条）：导出要给落盘全量（未被过滤的每一行）。
        // 9.679（m08438）：落盘行不再带 [HH:mm:ss.SSS] 前缀，文件名仍然带时间戳。
        val ui = main("GlassSheets.kt")
        assertTrue(ui.contains("store.readAll(store.file)"))
        assertTrue(ui.contains("val live = memory.isNotEmpty()"))
        assertTrue(ui.contains("store.name()"))
        // 9.693（用户 m13964）：边跑边导日志不许是 0 B —— 面板与运行共用同一个 LogStore，
        // 整份读放 IO 线程，读空时退回内存/屏幕那几行；面板自己另起实例就是那个空文件的来源。
        assertTrue("日志面板必须共用运行中那一份", ui.contains("remember { LogStore.get(ctx) }"))
        assertFalse("面板不能再另起一个 LogStore", ui.contains("LogStore(ctx)"))
        assertTrue("导出正文在 IO 线程读", ui.contains("val body = withContext(Dispatchers.IO) {"))
        val disk = main("LogStore.kt")
        assertTrue(disk.contains("fun get(ctx: Context): LogStore"))
        assertTrue(disk.contains("fun readAll(f: File): String"))
        assertTrue(disk.contains("fun name(): String = file.name"))
        assertFalse(disk.contains("timeFmt"))
        assertFalse(disk.contains("SimpleDateFormat(\"HH:"))
        // 9.693（用户 m13945）：链自己打回 ksu ready、/proc/modules 这次读不到时按链判成功，
        // 不许再把「缺证据」写成「没注册」（真机 99491 就栽在这条）。
        val run = main("RunModel.kt")
        assertTrue(run.contains("val chainReady = sawKsuReady(chain)"))
        assertTrue(run.contains("loaded || (state == ModuleObservation.UNKNOWN && chainReady)"))
        assertTrue(run.contains("internal const val KSU_READY_MARKER = \"[+] ksu ready\""))
    }

    @Test
    fun buttonsSwapShapeWithShizukuAuthorization() {
        // 9.675（用户口径，恢复 9.671）：授权状态决定形态 —— 没授权时「开始提权」缩成闪电圆钮、
        // 「日志」摊成长胶囊；授权后反过来。点圆钮先抖一下，再去做横幅那件事（去装 / 去授权）。
        val ui = main("GlassMainActivity.kt")
        assertTrue(ui.contains("val authorized = !needsAuth"))
        assertTrue(ui.contains("expanded = authorized,"))
        assertTrue(ui.contains("expanded = !authorized,"))
        assertTrue(ui.contains("onDenied = onBanner,"))
        assertTrue(ui.contains("label = if (busy) \"执行中…\" else \"开始提权\","))
        // 文案不再跟授权走（9.674 那套被用户否掉）
        assertFalse(ui.contains("runLabel"))
        // 9.688（m11905）：受限时点开始钮不再无反应 —— 直接跳 Shizuku（没装退商店再退官网），
        // 授权正常时仍不看授权，起跑交给链自己的门口判据。
        assertTrue(ui.contains("onRun = {"))
        assertTrue(ui.contains("if (needsAuth) {"))
        assertTrue(ui.contains("model.openShizuku()"))
        assertTrue("Shizuku 跳转入口在", ui.contains("val launchShizuku: () -> Unit = {"))
        assertTrue("没装 Shizuku 时回落到商店", ui.contains("market://details?id="))
        assertTrue("商店也起不来时退到官网", ui.contains("https://shizuku.rikka.app/"))
        assertTrue("装了就直接起它的前台入口", ui.contains("getLaunchIntentForPackage(SHIZUKU_PKG)"))
        assertFalse(ui.contains("if (needsAuth) handleBanner(authAction) else model.start"))
        // 回到前台重探一次授权（用户原话：包括从后台返回到前台）
        assertTrue(ui.contains("if (event == Lifecycle.Event.ON_RESUME) model.refresh()"))
    }
    /**
     * 9.693a（真机日志 extract-20261220-010945.log）：工作目录里残留了一个 chmod 不动的文件，
     * `mkdir -p $DIR/ksyms && chmod -R 777 $DIR` 于是 rc=1，被当成「建不了目录」直接早退。
     * 判据必须是「这两个目录真的可写」，不能是「chmod -R 没报错」。
     */
    @Test
    fun workdirCheckDoesNotDependOnRecursiveChmod() {
        val src = listOf("src/main/kotlin/com/extractkit/app/Ek99235.kt", "app/src/main/kotlin/com/extractkit/app/Ek99235.kt").map { java.io.File(it) }.first { it.isFile }.readText()
        assertFalse("还在用 chmod -R（会被外来的文件打成 rc=1）", src.contains("chmod -R"))
        assertTrue("没有可写探针", src.contains("echo EK99235_DIR_OK=1"))
        assertTrue("探针没被检查", src.contains("!mkOut.contains(\"EK99235_DIR_OK=1\")"))
        assertTrue("没有对两个目录分别 test -w", src.contains("test -w \$DIR && test -w \$DIR/ksyms"))
        // 目录本身仍要建出来，而且 chmod 只作用于我们自己这两个目录。
        assertTrue(src.contains("mkdir -p \$DIR/ksyms 2>/dev/null; chmod 0777 \$DIR \$DIR/ksyms 2>/dev/null;"))
    }


    /**
     * 9.693b（用户 m13906）：四条链在模块就绪那一刻都打同一串 "[+] ksu ready"，
     * App 的裁决行也用这一串 —— 日志里 grep 这一个词就能看到最后一步到底成了没有。
     */
    @Test
    fun ksuReadyMarkerIsSharedByAllChains() {
        fun src(p: String) = listOf(p, "app/" + p).map { java.io.File(it) }.first { it.isFile }.readText()
        listOf(
            "src/main/assets/payload/ek99235/ek99235_chain.sh",
            "src/main/assets/payload/ek53361/ek53361_chain.sh",
            "src/main/assets/payload/ek143204/ek143204_run.sh",
        ).forEach { p ->
            assertTrue("$p 没在模块就绪时打 [+] ksu ready", src(p).contains("echo \"[+] ksu ready\""))
        }
        val verdict = src("src/main/kotlin/com/extractkit/app/RunModel.kt")
        assertTrue(verdict.contains("\"[+] ksu ready · /proc/modules 里有 ksud"))
        // 9.693（用户 m13945）：读不到 /proc/modules 时（Shizuku 掉线）也要说清是「按链判」而不是沉默。
        assertTrue(verdict.contains("链已确认（模块这次读不到，Shizuku 掉线；不等于没注册）"))
        assertTrue(src("src/main/kotlin/com/extractkit/app/ExtractEngine.kt").contains("markers = listOf(\"[+] ksu ready\")"))
    }
}
