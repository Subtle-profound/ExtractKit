package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.678：三件事的守门测试。
 *
 * 1) LogFmt.tailLines —— 真机日志尾部那条 `und.ko size=387560 mode=ok` 是 takeLast(1200)
 *    按字符切出来的半行；按行凑才不会留半个证据行。
 * 2) 管理器认领 —— 9.677 之前 chain.sh 把 `mgr=unverified` 写死，全链从不看内核到底认没认。
 *    现在只允许由 post 落盘的 `EK53361_MGR_STATE=` 推导，且任何非 crowned 证据都必须仍是 unverified。
 * 3) su 探存在性 —— 真机 su 在 /data/adb/ksu/bin/su，旧候选表首项是 /data/local/tmp/su，
 *    每次探测都会留一条 rc=127 的噪声结果行。
 */
class Ek53361MgrEvidenceTest {

    private fun asset(rel: String): String =
        listOf(
            "src/main/assets/$rel",
            "app/src/main/assets/$rel",
        ).map { File(it) }.firstOrNull { it.isFile }?.readText()
            ?: error("找不到 assets/$rel，cwd=" + File(".").absolutePath)

    // ---------------------------------------------------------------- tailLines

    @Test
    fun tailLinesNeverSplitsAPartialLine() {
        val text = (1..200).joinToString("\n") {
            "EK53361_BIND_KO=/data/local/tmp/ek53361/manager-bound.ko size=387560 mode=ok #" + it
        }
        val out = LogFmt.tailLines(text, 1200)
        assertTrue("按行凑的预算被突破: " + out.length, out.length <= 1320)
        for (line in out.lines()) {
            assertFalse("出现了半行: " + line, line.endsWith("und.ko size=387560 mode=ok"))
            assertTrue("行被截断: " + line, line.startsWith("EK53361_BIND_KO="))
        }
        assertTrue("没有保留最新一行", out.endsWith("#200"))
    }

    @Test
    fun tailLinesKeepsTextThatFitsAndKeepsOneOversizedLine() {
        assertEquals("a\nb", LogFmt.tailLines("a\nb", 1200))
        val one = "x".repeat(3000)
        assertEquals(one, LogFmt.tailLines(one, 1200))
    }

    @Test
    fun payloadOutcomesUseTailLinesNotCharacterSlice() {
        for (f in listOf("Ek53361.kt", "Ek99235.kt")) {
            val src = File("src/main/kotlin/com/extractkit/app/$f").takeIf { it.isFile }
                ?: File("app/src/main/kotlin/com/extractkit/app/$f")
            val body = src.readText()
            assertFalse("$f 还在按字符切", body.contains("takeLast(1200)"))
            assertTrue("$f 没有走 LogFmt.tailLines", body.contains("LogFmt.tailLines(notes.toString())"))
        }
    }

    // ---------------------------------------------------------------- mgr evidence

    @Test
    fun chainNoLongerHardcodesMgrUnverified() {
        val chain = asset("payload/ek53361/ek53361_chain.sh")
        assertFalse("chain.sh 还在写死 mgr=unverified", chain.contains("mgr=unverified"))
        assertTrue("chain.sh 没有读 MGR_STATE", chain.contains("EK53361_MGR_STATE="))
        assertTrue("chain.sh 没有把证据带进结论行", chain.contains("mgr_evidence="))
        assertEquals("两条成功行没有全部改用 MGRX", 2, chain.split("\$MGRX what=").size - 1)
    }

    @Test
    fun postProbeClassifiesCrowningAndDenied13() {
        val post = asset("payload/ek53361/ek53361_post.sh")
        // 这颗 ko 只打 "KernelSU: Crowning manager: uid=%d"，参考套件那套 pkg(uid=) 串永远匹配不到
        assertTrue("没有 crowning 证据串", post.contains("Crowning manager:"))
        assertFalse("还在用参考套件的 pkg(uid=) 匹配串", post.contains("Crowning manager: \$MGR(uid="))
        assertTrue("没有按 uid 计数", post.contains("grep -Fc \"uid=\$_want\""))
        assertTrue("没有 packages.list -13 证据串", post.contains("open /data/system/packages.list failed"))
        for (s in listOf("MGR_STATE=crowned", "MGR_STATE=crowned_other_uid", "MGR_STATE=denied13",
                         "MGR_STATE=detected_only", "MGR_STATE=no_evidence")) {
            assertTrue("缺少分类 \$s", post.contains(s))
        }
        assertTrue("没有把状态落盘给 chain", post.contains("EK53361_MGR_STATE=\$MGR_STATE pkg="))
        assertTrue("没有写 mgr.state", post.contains("\$D/mgr.state"))
        assertTrue("状态行没有 uid= 字段（chain.sh 靠它取 uid）", post.contains("uid=\${MGR_UID_SEEN:-none} src="))
    }

    @Test
    fun packagesListWindowIsGuardedAndAlwaysRestored() {
        val post = asset("payload/ek53361/ek53361_post.sh")
        assertTrue("没有幂等恢复函数", post.contains("mgr_pl_restore()"))
        assertTrue("EXIT trap 没带 mode 恢复", post.contains("trap 'mgr_pl_restore; restore_enforcing' EXIT"))
        assertTrue("信号 trap 没带 mode 恢复", post.contains("trap 'mgr_pl_restore; restore_enforcing; exit 143' INT TERM HUP"))
        // 9.679：post 子进程的 cred 是 finit_module 调用者快照，没有 DAC_OVERRIDE/FOWNER ——
        // 9.678 真机上裸 chmod 0644 就是 window_failed reason=chmod_denied mode=640，必须走 su
        assertFalse("还在裸 chmod", post.contains("chmod 0644 \"\$PLF\""))
        val chmodAt = post.indexOf("-c \"chmod 0644 \$PLF\"")
        val pf = post.indexOf("MGR_PLF=\"\$PLF\"; MGR_PLM=\"\$_pm\"")
        assertTrue("没有走 su 的 chmod", chmodAt > 0)
        assertTrue("没有先登记原 mode", pf > 0)
        assertTrue("chmod 出现在登记之前", chmodAt > pf)
        assertTrue("窗口内没有显式恢复", post.indexOf("mgr_pl_restore", chmodAt) > chmodAt)
        assertTrue("已经 crowned 的没有短路", post.contains("reason=already_crowned"))
        assertTrue("没有 crowning 命中计数", post.contains("EK53361_CROWN_HIT=\$_hit"))
        assertTrue("窗口命中没有落成 registered", post.contains("DYNREG=registered; DYN_EVIDENCE=crowning_dmesg"))
        assertFalse("旧轮询函数还在", post.contains("mgr_crown_poll"))
    }

    // ---------------------------------------------------------------- su 探针

    @Test
    fun rootProbeFiltersCandidatesBeforeTryingThem() {
        val shell = File("src/main/kotlin/com/extractkit/app/Shell.kt").takeIf { it.isFile }
            ?: File("app/src/main/kotlin/com/extractkit/app/Shell.kt")
        val body = shell.readText()
        assertTrue("没有 existence 预筛", body.contains("private fun existingRootCandidates()"))
        assertTrue("预筛没有被 probeRoot 调用", body.contains("for (cand in existingRootCandidates())"))
        assertTrue("探针命令 rc 不是恒 0", body.contains("command -v su >/dev/null 2>&1 && echo EKSU=su; true"))
        val idxKsuBin = body.indexOf("\"/data/adb/ksu/bin/su -c\",")
        val idxTmpSu = body.indexOf("\"/data/local/tmp/su -c\",")
        assertTrue("没有 /data/adb/ksu/bin/su 候选", idxKsuBin > 0)
        assertTrue("/data/adb/ksu/bin/su 不在最前", idxTmpSu > idxKsuBin)
    }
}
