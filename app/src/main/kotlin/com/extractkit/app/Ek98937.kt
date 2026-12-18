package com.extractkit.app

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** CVE-2026-98937 integration, independent of the legacy kernel tables. */
internal object Ek98937 {
    const val DIR = "/data/local/tmp/ek98937"
    /** The g5549 6.6.118 build already carries the CVE-2026-98937 fix; GhostLock must never run on it. */
    private const val PATCHED_GIT = "g554929766a0d"
    const val GATE_LIVE = "EK98937_KSU_LIVE"
    const val GATE_PATCHED = "EK98937_PATCHED"
    const val GATE_UNVERIFIED = "EK98937_UNVERIFIED_ABI"

    /** Release-suffix check only: another build or an unknown ABI is never inferred from a matching KMI. */
    internal fun isPatchedRelease(release: String): Boolean {
        val tokens = release.lowercase().split('-')
        val commits = tokens.filter { Regex("^g[0-9a-f]+$").matches(it) }
        return commits.size == 1 && commits.single() == PATCHED_GIT
    }

    /** Same criterion as the chain's `grep -q "^kernelsu " /proc/modules`; an empty output is never live. */
    internal fun moduleLive(procModules: String?): Boolean =
        procModules?.lineSequence()?.any { it.startsWith("kernelsu ") } == true

    /**
     * Fail-closed preflight. Blank opsHex would make the asset script guess a four-record plan from
     * kallsyms; that inference is not an ABI proof, so it is refused before any payload is pushed.
     * A nonblank plan is an explicit operator parameter (chain never builds one when OPS is set).
     * The only release refused even with an explicit plan is the known-fixed g5549 build.
     */
    internal fun abiGate(kernel: String, opsHex: String?): String? = when {
        isPatchedRelease(kernel) -> GATE_PATCHED
        opsHex.isNullOrBlank() -> GATE_UNVERIFIED
        else -> null
    }
    private const val A = "payload/ek98937/"
    private const val EOF = "<<ek98937-eof>>"
    private val EXEC = listOf("ek98937_engine", "ek98937_engine_ops", "ek98937_tracefs_core", "ek98937_calib_exec", "ek98937_kpatch", "ek98937_ksud", "ek98937_policy", "ek98937_chain.sh", "ek98937_kptr.sh", "ek98937_install_ksud.sh", "ek98937_patch.sh", "ek98937_load.sh", "ek98937_policy.sh")
    private val DATA = listOf("ek98937_root.ko", "ek98937_symnames.txt")
    /** Bundled LKM variants. 5.15 ships two vendor builds; every other KMI has one module. */
    internal val BUNDLED_LKM = linkedMapOf(
        "5.15-android13" to "ek98937_lkm_5.15-android13.ko",
        "5.15-android14" to "ek98937_lkm_5.15-android14.ko",
        "6.1" to "ek98937_lkm_6.1.ko",
        "6.6" to "ek98937_lkm_6.6.ko",
        "6.12" to "ek98937_lkm_6.12.ko",
        "6.18" to "ek98937_lkm_6.18.ko",
    )
    /** Releases extracted from the local boot-image set; the table lists kernels, never payload file names. */
    internal val KERNELS = listOf(
        "5.4.295-qgki-g0fb2656b2b50",
        "5.15.194-android13-8-gd1cdcc28f0f7",
        "5.15.197-g6cd3806ca286-dirty",
        "6.1.128-android14-11-g52c266270871",
        "6.1.128-android14-11-gdb3dc12cc397",
        "6.1.157-android14-11-g08de1e2b38ba",
        "6.1.157-android14-11-g17aaa32c57d4",
        "6.1.157-android14-11-g2646292297b1",
        "6.1.157-android14-11-g3306a328b7be",
        "6.1.157-android14-11-g8ad5c88ab453",
        "6.1.157-android14-11-gaaa383620ebf",
        "6.1.157-android14-11-gce4c681b9fb2",
        "6.1.157-android14-11-gce4e205aeafb",
        "6.1.157-android14-11-maybe-dirty",
        "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
        "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k",
        "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
        "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
        "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
        "6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
        "6.6.118-android15-8-ga812a1946391-abogki576098434-4k",
        "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
        "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
        "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k",
    )
    /** Major.minor of the release; this is a lookup key, not an allow-list. */
    fun kmi(release: String): String? = ReleaseMatrix.majorMinor(release)
    fun bundledKmis(): List<String> = BUNDLED_LKM.keys.toList()
    fun lkmAsset(release: String): String? {
        val mm = kmi(release) ?: return null
        val key = if (mm == "5.15") {
            if (release.lowercase().contains("android13")) "5.15-android13" else "5.15-android14"
        } else mm
        // No version-number gate: an absent module is reported as a missing asset, never as an unsupported kernel.
        return BUNDLED_LKM[key]?.let { "lkm/$it" }
    }

    /**
     * [opsHex] is an explicit GhostLock plan. Blank no longer delegates planning to ek98937_chain.sh:
     * the script's kallsyms-derived plan and bundled legacy engine are unverified across ABIs and are blocked.
     * A nonblank plan uses [initTaskOffHex] when supplied, otherwise derives init_task from the release-exact calibrated symbols.
     * An already-live kernelsu module is reused (OK) before any ABI decision, matching the chain shortcut.
     */
    suspend fun run(ctx: Context, kernel: String, log: (String) -> Unit, onStage: (String) -> Unit, baseHex: String? = null, opsHex: String? = null, initTaskOffHex: String? = null, onPhase: ((RunPhase) -> Unit)? = null): Outcome {
        val (_, modules) = Shell.exec("grep '^kernelsu ' /proc/modules 2>/dev/null || true")
        if (moduleLive(modules)) {
            log("[ek98937] kernelsu already live; reuse")
            onStage("kernelsu live; reuse")
            return Outcome(true, GATE_LIVE, "98937: kernelsu already live; no engine started")
        }
        when (abiGate(kernel, opsHex)) {
            GATE_PATCHED -> {
                log("[ek98937] release $kernel contains $PATCHED_GIT (CVE already fixed); refusing GhostLock")
                return Outcome(false, GATE_PATCHED, "98937: CVE-2026-98937 is already fixed in this release")
            }
            GATE_UNVERIFIED -> {
                log("[ek98937] ABI not verified for $kernel; blank opsHex would auto-generate a guessed plan, refusing")
                return Outcome(false, GATE_UNVERIFIED, "98937: no explicit ops plan and no verified ABI for this release")
            }
        }
        val selectedLkm = lkmAsset(kernel) ?: return Outcome(false, "EK98937_LKM", "98937: no bundled LKM key for $kernel; add a module for this KMI")
        val assets = (EXEC + DATA + selectedLkm).associateWith { p -> runCatching { ctx.assets.open(A + p).use { it.readBytes() } }.getOrNull() ?: return Outcome(false, "EK98937_ASSET", "apk missing ${A}$p (selected LKM for $kernel)") }
        // Calibrated kernels have a release-exact BTF layout sidecar.  Keep the original helper bytes when no layout exists.
        val rootLayout = EkSymsStore.structureFor(ctx, kernel)
        val helperBytes = if (rootLayout == null) assets.getValue("ek98937_root.ko") else {
            Ek98937Root.patch(assets.getValue("ek98937_root.ko"), rootLayout) ?: return Outcome(false, "EK98937_ROOT_LAYOUT", "98937: root helper does not match calibrated task layout")
        }
        onPhase?.invoke(RunPhase.PREPARE)
        val (mk, mo) = Shell.exec("rm -rf ${DIR}; mkdir -p ${DIR}/relay ${DIR}/lkm; chmod 777 ${DIR} ${DIR}/relay")
        if (mk != 0) return Outcome(false, "EK98937_DIR", mo)
        for ((p, bytes) in assets) {
            // The chain receives one canonical runtime module. This keeps KMI dispatch in the APK,
            // where the 5.15 android13/android14 vendor variants are distinguishable.
            val dest = if (p.startsWith("lkm/")) "${DIR}/lkm/ek98937_lkm_runtime.ko" else "${DIR}/${p.substringAfterLast('/')}"
            val data = when {
                p == "ek98937_root.ko" -> helperBytes
                // Official KSU KO is adapted in memory to this release; original asset stays intact.
                p.startsWith("lkm/") -> Ek98937Module.adapt(bytes, kernel) ?: return Outcome(false, "EK98937_KO_LAYOUT", "98937: cannot adapt vermagic of $p for $kernel")
                else -> bytes
            }
            val (rc, out) = Shell.pushFile(dest, data, p in EXEC)
            if (rc != 0) return Outcome(false, "EK98937_PUSH", "push ${p}: ${out}")
        }
        log("[ek98937] bundled LKM: ${selectedLkm.substringAfterLast('/')} for $kernel")
        if (rootLayout != null) log("[ek98937] root helper task offsets from BTF: real_cred=${rootLayout["task_real_cred"]} cred=${rootLayout["task_cred"]}")
        // The device script is the single plan builder: it alone knows the final runtime base
        // (including tracefs calibration). Kotlin only forwards explicit overrides and env.
        val planOps = opsHex
        val resolvedBase = baseHex?.trim()
        val env = if (resolvedBase.isNullOrBlank()) "" else "EK98937_BASE=" + (resolvedBase.takeIf { it.matches(Regex("0[xX][0-9a-fA-F]+")) } ?: return Outcome(false, "EK98937_BASE", "invalid base")) + " "
        val opsEnv = if (planOps.isNullOrBlank()) "" else {
            if (planOps.length > 511 || !planOps.matches(Regex("[0-9a-fA-FxX:@,]+"))) return Outcome(false, "EK98937_OPS", "invalid ops plan")
            "EK98937_OPS=" + planOps + " "
        }
        val taskEnv = if (planOps.isNullOrBlank()) "" else {
            val h = initTaskOffHex ?: Ek98937Profile.initTaskOffsetFor(ctx, kernel) ?: return Outcome(false, "EK98937_INIT_TASK_OFF", "init_task offset required with ops plan; calibrate this release")
            val digits = h.removePrefix("0x").removePrefix("0X")
            if (!h.matches(Regex("0[xX][0-9a-fA-F]{1,16}")) || digits.all { it == '0' }) return Outcome(false, "EK98937_INIT_TASK_OFF", "invalid init_task offset")
            if (initTaskOffHex == null) log("[ek98937] init_task offset from calibrated symbols: $h")
            "EK98937_INIT_TASK_OFF=" + h + " "
        }
        // 9.644: tracked 会话可被真正终止；循环每轮响应协程取消。
        onPhase?.invoke(RunPhase.EXEC)
        val session = Shell.stream(opsEnv + taskEnv + env + "sh ${DIR}/ek98937_chain.sh", tracked = true) ?: return Outcome(false, "EK98937_SHELL", "UserService unavailable")
        val q = LinkedBlockingQueue<String>()
        val readError = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val reader = Thread {
            try {
                val br = java.io.BufferedReader(java.io.InputStreamReader(session.input, Charsets.UTF_8))
                while (true) { val line = br.readLine() ?: break; q.put(line) }
            } catch (t: Throwable) {
                readError.set(t.toString())
            } finally { q.put(EOF) }
        }.apply { isDaemon = true; start() }
        var ok = false
        var timedOut = false
        var eof = false
        val deadline = System.currentTimeMillis() + 1800_000L
        try {
            while (true) {
                // 每轮 poll 前响应取消：CancellationException 不进普通 catch，由 finally 终止远端后继续上抛。
                currentCoroutineContext().ensureActive()
                if (System.currentTimeMillis() > deadline) { timedOut = true; break }
                val line = q.poll(150, TimeUnit.MILLISECONDS) ?: continue
                if (line == EOF) { eof = true; break }
                log(line)
                if (line.contains("EK98937_RESULT=OK")) ok = true
                if (line.startsWith("[ek98937]")) onStage(line.removePrefix("[ek98937] ").take(48))
            }
        } finally {
            runCatching { reader.interrupt() }
            // 9.644: 正常 EOF 仅关本地读端；超时 / 取消 / 异常才 terminate 远端进程树。
            if (streamEndAction(eof = eof, parked = false) == StreamEndAction.CLOSE) {
                try { session.close() } catch (ce: CancellationException) { throw ce } catch (_: Throwable) {}
            } else {
                try { session.terminate() } catch (ce: CancellationException) { throw ce } catch (_: Throwable) {}
            }
        }
        if (timedOut) {
            log("[ek98937] timed out waiting for the chain")
            return Outcome(false, "EK98937_TIMEOUT", "98937 native stage did not finish in time")
        }
        readError.get()?.let {
            log("[ek98937] log reader failed before clean EOF: $it")
            return Outcome(false, "EK98937_READ_ERROR", "log reader failed before clean EOF: $it")
        }
        return Outcome(ok, if (ok) "EK98937_RAW_OK" else "EK98937_NOT_READY", if (ok) "98937 native stage reported OK" else "98937 native stage did not report OK; inspect log")
    }
}
