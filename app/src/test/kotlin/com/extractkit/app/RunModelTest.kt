package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RunModelTest {

    @Test
    fun absentShizukuShowsInstall() {
        val b = bannerFor(ShellState.ABSENT, rooted = false, busy = false, stage = "", lastFail = null)
        assertEquals("环境受限", b.title)
        assertEquals(BannerAction.INSTALL_SHIZUKU, b.action)
    }

    @Test
    fun noPermissionAsksForGrant() {
        val b = bannerFor(ShellState.NO_PERM, rooted = false, busy = false, stage = "", lastFail = null)
        assertEquals("需要授权", b.title)
        assertEquals(BannerAction.REQUEST_PERM, b.action)
    }

    @Test
    fun grantedAndIdleIsReady() {
        val b = bannerFor(ShellState.CONNECTED, rooted = false, busy = false, stage = "", lastFail = null)
        assertEquals("就绪", b.title)
        assertEquals(BannerAction.NONE, b.action)
    }

    @Test
    fun busyShowsStage() {
        val b = bannerFor(ShellState.CONNECTED, rooted = false, busy = true, stage = "预检环境", lastFail = null)
        assertEquals("执行中", b.title)
        assertEquals("预检环境", b.sub)
    }

    @Test
    fun failureBeatsRooted() {
        val b = bannerFor(ShellState.CONNECTED, rooted = true, busy = false, stage = "", lastFail = "CHAIN_STOP:check_uid0")
        assertEquals("未成功", b.title)
        assertEquals(BannerAction.SHOW_LOG, b.action)
    }

    @Test
    fun failureWithoutShellAsksForPermission() {
        val b = bannerFor(ShellState.NO_PERM, rooted = false, busy = false, stage = "", lastFail = "CHAIN_STOP:check_uid0")
        assertEquals("需要授权", b.title)
        assertEquals(BannerAction.REQUEST_PERM, b.action)
    }

    @Test
    fun rootedShowsOpenManager() {
        val b = bannerFor(ShellState.CONNECTED, rooted = true, busy = false, stage = "", lastFail = null)
        assertEquals("已提权", b.title)
        assertEquals(BannerAction.OPEN_MANAGER, b.action)
    }

    @Test
    fun bootSuccessShowsRootedWithoutShizuku() {
        // 9.384: 本次开机已成功过，Shizuku 没起来也显示已提权，并且能点开管理器
        val b = bannerFor(
            ShellState.ABSENT, rooted = false, busy = false, stage = "", lastFail = null,
            succeededThisBoot = true, okManagerPkg = "com.sukisu.nova",
        )
        assertEquals("已提权", b.title)
        assertEquals(BannerAction.OPEN_MANAGER, b.action)
    }

    @Test
    fun bootSuccessWithoutManagerStaysQuiet() {
        val b = bannerFor(
            ShellState.ABSENT, rooted = false, busy = false, stage = "", lastFail = null,
            succeededThisBoot = true, okManagerPkg = null,
        )
        assertEquals("已提权", b.title)
        assertEquals(BannerAction.NONE, b.action)
    }

    @Test
    fun authFailuresClearOnceGranted() {
        // 9.338: 授权类失败在授权成功后要能被 refresh() 清掉，否则横幅永远停在「需要授权」
        assertTrue(isAuthFail("unauthorized. auth prompt shown; allow it then tap Start again"))
        assertTrue(isAuthFail("start Shizuku and grant access first"))
        assertTrue(isAuthFail("Shizuku 未运行"))
        assertTrue(isAuthFail("permission denied"))
        // 链路本身的失败是证据，不能被授权清掉
        assertFalse(isAuthFail("CHAIN_STOP:check_uid0"))
        assertFalse(isAuthFail("self cell install failed"))
        assertFalse(isAuthFail("no root manager detected; long-press the manager row to pick one"))
    }

    @Test
    fun authBannerInvitesTheShizukuApp() {
        val b = bannerFor(ShellState.NO_PERM, rooted = false, busy = false, stage = "", lastFail = null)
        assertTrue(b.sub.contains("Shizuku"))
        assertTrue(b.sub.contains("刷新"))
    }

    @Test
    fun backendLabelFollowsPref() {
        // 9.323: the chain list shows the vulnerability number plus its principle, so the
        // backend label carries the CVE id instead of the internal chain id.
        assertEquals("CVE-2026-99491 · tracefs 分支", backendOf())
        // 9.527（m21649）：99491 只保留 tracefs 一支，标签不再随 prefs 分叉；
        // 旧装机残留的 "real_cred"/"no-tracefs" 也必须落到同一个标签。
        assertEquals("CVE-2026-99491 · tracefs 分支", backendOf(wacom = true))
        assertEquals("CVE-2026-99491 · tracefs 分支",
            backendOf(wacom = true, wacomMode = "tracefs"))
        assertEquals("CVE-2026-99491 · tracefs 分支",
            backendOf(wacom = true, wacomMode = "real_cred"))
        assertEquals("CVE-2026-99491 · tracefs 分支",
            backendOf(wacom = true, wacomMode = "no-tracefs"))
    }

    @Test
    fun backendLabelHasDedicated99235Arm() {
        // 9.535: 99235 是独立第 4 条链路，标签必须与另外三条区分。
        assertEquals("CVE-2026-99235 · tracefs hist UAF",
            backendOf(ek99235 = true))
        assertEquals("CVE-2026-99235 · tracefs hist UAF",
            backendOf(wacom = true, ek99235 = true))
        // 53361 仍然压过 99235。
        assertEquals("CVE-2026-53361 · 内核提权链",
            backendOf(wacom = true, ek99235 = true, ek = true))
    }

    @Test
    fun procModulesDetectsKsuModule() {
        // 9.588：成功判定收口到 /proc/modules —— 内核模块在即成功，不再读 package_name 回读。
        assertTrue(ksudModuleLoadedFromProc("kernelsu 204800 0 - Live 0xffffffc0" + "\n"))
        assertTrue(ksudModuleLoadedFromProc("ksu 204800 0 - Live 0xffffffc0" + "\n"))
        assertTrue(ksudModuleLoadedFromProc("ksud 204800 0 - Live 0xffffffc0" + "\n"))
        assertTrue(ksudModuleLoadedFromProc("kernelsu_lkm 204800 0 - Live 0xffffffc0" + "\n"))
        assertTrue(ksudModuleLoadedFromProc("kernelsu_abc 204800 0 - Live 0xffffffc0" + "\n"))
        // 多模块混排也要命中
        assertTrue(ksudModuleLoadedFromProc("binder 1 0 - Live 0x1" + "\n" + "kernelsu 2 0 - Live 0x2" + "\n"))
    }

    @Test
    fun procModulesRejectsUnrelatedAndReadbackLines() {
        assertFalse(ksudModuleLoadedFromProc(""))
        assertFalse(ksudModuleLoadedFromProc("binder 204800 0 - Live 0xffffffc0" + "\n"))
        assertFalse(ksudModuleLoadedFromProc("my_custom_module 204800 0 - Live 0xffffffc0" + "\n"))
        // 内核参数回读行 / 包名字样不能误判成模块
        assertFalse(ksudModuleLoadedFromProc("package_name:kernelsu" + "\n"))
    }

    @Test
    fun moduleReadKeepsTransportFailureSeparateFromAnAbsentModule() {
        assertEquals(ModuleObservation.LOADED,
            classifyProcModulesRead(0, "binder 1 0 - Live 0x1\nkernelsu 2 0 - Live 0x2\n"))
        assertEquals(ModuleObservation.ABSENT,
            classifyProcModulesRead(0, "binder 1 0 - Live 0x1\n"))
        // A failed shell returns its exception as output with exit -1. That is not a module list.
        assertEquals(ModuleObservation.UNKNOWN,
            classifyProcModulesRead(-1, "android.os.DeadObjectException: binder has died"))
        assertEquals(ModuleObservation.UNKNOWN, classifyProcModulesRead(-1, "UserService 未连接"))
        assertEquals(ModuleObservation.UNKNOWN, classifyProcModulesRead(0, ""))
        assertEquals(ModuleObservation.UNKNOWN, classifyProcModulesRead(1, "permission denied"))
    }

    @Test
    fun everyRunningChainUsesOnlyTheLiveKsudModuleAsItsVerdict() {
        val src = java.io.File("src/main/kotlin/com/extractkit/app/RunModel.kt").readText()
        assertFalse(src.contains("moduleLoadedNow"))
        assertFalse(src.contains("= awaitKsudModuleLoaded"))
        // One preflight read, one probe in the shared helper; every branch uses that helper.
        // 三处 + 门口那一次（preflight 里判「模块已在，不需要管理器」）
        assertEquals(4, Regex("moduleObservation\\(").findAll(src).count())
        assertTrue(src.contains("if (moduleObservation() == ModuleObservation.LOADED)"))
        // 一个定义 + 四个调用（三条链 + 门口那次「模块已在」早退）。
        // 98937、CALIB 两条链删除后各少一个调用点。
        // 9.682：第五条链（EK-143204）多一处调用点，5 → 6。
        assertEquals(7, Regex("settleOnModule\\(").findAll(src).count())
        // 每条链把自己的 Outcome 交给同一个裁决点：失败原因以链路自身为准。
        assertEquals(6, Regex("settleOnModule\\(managerPkg, ").findAll(src).count())
        assertEquals(5, Regex("settleOnModule\\(managerPkg, outcome\\)").findAll(src).count())
        assertTrue(src.contains("failHeadline(chain.stage) to chainFailureText(chain.stage, chain.detail)"))
        assertTrue(src.contains("managerNotRegisteredText()"))
        assertTrue(src.contains("moduleUnknownText()"))
        // 99491 tracefs raw 已固定禁用：RunModel 不再读取旧的 raw 开关，也不再有 raw 分支。
        assertFalse(src.contains("useEk99491TracefsRaw"))
        assertFalse(src.contains("runEk99491TracefsRaw"))
        assertFalse(src.contains("ChainKind.EK98937"))
        assertFalse(src.contains("settleOnModule(managerPkg = null)"))
        // 9.693（用户 m13945）：模块列表读得到就以它为准；只有读不到（UNKNOWN）时才允许链自己的
        // ksu ready 顶上 —— 真机上 Shizuku 中途掉线，99491 明明 late_load=true 却被判失败。
        assertTrue(src.contains("val success = if (m6) chain!!.ok && (loaded || state == ModuleObservation.UNKNOWN)"))
        assertTrue(src.contains("else loaded || (state == ModuleObservation.UNKNOWN && chainReady)"))
        assertTrue(src.contains("rooted = success"))
        assertTrue(src.contains("val state = moduleObservation(waitMs)"))
        assertFalse(src.contains("rooted = outcome.ok"))
        assertFalse(src.contains("rootedNow"))
        assertFalse(src.contains("if (outcome.ok) moduleObservation"))
        assertFalse(src.contains("ModuleObservation.LOADED, ModuleObservation.UNKNOWN -> null"))
        // Diagnostics may still contain outcome.ok; never assign or branch the verdict on it.
        assertFalse(src.contains("if (outcome.ok)"))
        assertFalse(src.contains("out.ok"))
        // 提前返回路径同样落定裁决：finally 不能再因 !rooted 去 refresh 覆盖。
        assertTrue(src.contains("if (!settledThisRun && !rooted) refresh()"))
        assertTrue(src.contains("if (!busy && runSeq == gen && verdictSeq == vgen) rooted = probed"))
    }

    @Test
    fun startRoutingOrderMatchesBackendLabelPriority() {
        val src = java.io.File("src/main/kotlin/com/extractkit/app/RunModel.kt").readText()
        val sel = src.substringAfter("private fun selectedChain(").substringBefore("private suspend fun beginRun")
        val i53361 = sel.indexOf("ChainKind.EK53361")
        val i99235 = sel.indexOf("ChainKind.EK99235")
        val i99491 = sel.indexOf("ChainKind.EK99491")
        // 53361 > 99235 > 99491 > 默认 uid0，与 backendOf() 的标签序一致；
        // 标定链（ChainKind.CALIB）已整条删除，路由里不许再有它的分支。
        assertFalse(sel.contains("ChainKind.CALIB"))
        assertTrue(i53361 >= 0 && i99235 > i53361 && i99491 > i99235)
        // 门口（用户 m01283 第 1/7 条）：Shizuku 三态 → 可跑判据 → 才 beginRun。
        val pre = src.substringAfter("private suspend fun preflight(").substringBefore("private fun selectedChain(")
        // 9.673（用户第 1 条）：授权不再是起跑门 —— 门口没有 ABSENT / NO_PERM 的拒绝分支了，
        // 没授权也照样把文件推上去，失败原因由链自己报（比门口一句「未授权」更好诊断）。
        assertFalse(pre.contains("ShellState.ABSENT"))
        assertFalse(pre.contains("ShellState.NO_PERM"))
        // 已授权但服务还没连上时只做一次 best-effort 连接，连不上也不拦。
        assertTrue(pre.contains("runCatching { engine.ensureShell() }"))
        // 读不到内核版本只记一行，不拦：链拿到空串会自己报错。
        val blankKernel = pre.substring(pre.indexOf("if (kernel.isBlank())"), pre.indexOf("ChainGate.block"))
        assertTrue(pre.contains("if (kernel.isBlank())"))
        assertFalse(blankKernel.contains("refuse("))
        assertFalse(blankKernel.contains("return null"))
        assertTrue(pre.indexOf("if (kernel.isBlank())") < pre.indexOf("ChainGate.block"))
        assertTrue(pre.indexOf("Chain.alive()") < 0)  // 不是在门口再造一个探测层
        assertTrue(pre.contains("shellStateOf(Shell.alive(), Shell.granted(), Shell.connected())"))
        val start = src.substringAfter("fun start(").substringBefore("private suspend fun preflight")
        assertTrue(start.indexOf("preflight(app, managerPkg)") < start.indexOf("beginRun(app, plan, managerPkg)"))
        // 管理器选择也是起跑前就该说清的事：判在 preflight 里，beginRun 里只留兜底。
        // m02414：状态栏只放短词，长句进日志（refuse(title, detail)）。
        assertTrue(pre.contains("未选择管理器"))
        assertTrue(pre.contains("refuse("))
        assertTrue(start.contains("if (plan == null)"))
        // 门口不过：只留 notice，不建 run#N、不开日志文件、不动 busy 之外的运行态。
        assertTrue(start.indexOf("return@launch") < start.indexOf("beginRun(app, plan, managerPkg)"))
        assertEquals("CVE-2026-53361 · 内核提权链", backendOf(ek = true, ek99235 = true))
        assertFalse(src.contains("runCalib("))
    }
    @Test
    fun onlyLoadedCertifiesSuccessAndUnreadableEvidenceIsNotSilentlySuccessful() {
        assertTrue(ksudModuleIsSuccess(ModuleObservation.LOADED))
        assertFalse(ksudModuleIsSuccess(ModuleObservation.ABSENT))
        assertFalse(ksudModuleIsSuccess(ModuleObservation.UNKNOWN))
        // m02414：状态栏两串都是短词，长句只在 *Detail() 里（进日志）。
        assertEquals("注册管理器失败", managerNotRegisteredText())
        assertEquals("无法确认注册", moduleUnknownText())
        assertTrue(managerNotRegisteredDetail().contains("uid=0"))
        assertTrue(moduleUnknownDetail().contains("不等于未注册"))
    }

}
