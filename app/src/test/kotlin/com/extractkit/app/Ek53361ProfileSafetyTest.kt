package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** CVE-2026-53361 审计修复的定向回归：6.1 写槽、5.15 fail-closed、BTF 目标语义。 */
class Ek53361ProfileSafetyTest {
    private val fixed61 = listOf("g3306a328b7be", "g8ad5c88ab453", "g3cb4124251e1", "gdb3dc12cc397")
    private val blocked515 = listOf("gd1cdcc28f0f7", "g6cd3806ca286")

    private fun asset(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel", "extract-kit/app/src/main/assets/$rel")
            .map(::File).firstOrNull { it.isFile } ?: error("missing asset $rel")

    private fun assetDir(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel", "extract-kit/app/src/main/assets/$rel")
            .map(::File).firstOrNull { it.isDirectory } ?: error("missing asset dir $rel")

    private fun profile(token: String): Map<String, String> =
        asset("payload/ek53361/profiles/ek53361-$token.profile").readLines()
            .filter { !it.trimStart().startsWith("#") && it.contains('=') }
            .associate { line -> val at = line.indexOf('='); line.substring(0, at).trim() to line.substring(at + 1).trim() }

    private fun le32(buf: ByteArray, at: Int): Long {
        var v = 0L
        for (i in 0..3) v = v or ((buf[at + i].toLong() and 0xffL) shl (8 * i))
        return v
    }

    private fun putLe64(buf: ByteArray, at: Int, value: Long) {
        for (i in 0..7) buf[at + i] = ((value ushr (8 * i)) and 0xffL).toByte()
    }

    /** 按生产 skbhost 的两条 unlink 写：*(F)=T-8，*(T)=F；返回同一 cred 镜像。 */
    private fun unlinkImage(fOff: Int, tOff: Int): ByteArray {
        val base = 0xffffffc010000000UL.toLong() // maintain high dword 0xffffffc0 of kernel pointers
        val f = base + fOff
        val t = base + tOff
        val cred = ByteArray(0xb0)
        putLe64(cred, fOff, t - 8L)
        putLe64(cred, tOff, f)
        return cred
    }

    @Test fun fixed61ProfilesUseWriteStartsAndPreserveUidField() {
        for (token in fixed61) {
            val p = profile(token)
            assertEquals(token, p["token"])
            assertEquals("0x2c", p["cred_fsuid_off"])
            assertEquals("0x3c", p["cred_caps_off"])
            assertEquals("0x4", p["cred_uid_off"])
            assertFalse("$token must stay enabled", p["chain2_enabled"] == "0")
            assertEquals("0x1178", p["uhid_waitq_off"])
            assertEquals("0x2400", p["uhid_worker_off"])
        }
    }

    @Test fun real611BtfSupportsCorrectedUnalignedWriteStarts() {
        val raw = javaClass.classLoader!!.getResourceAsStream("g17aaa32c57d4.btf")!!.readBytes()
        val btf = Btf.parse(raw)
        val uid = btf.memberOffset("cred", "uid") ?: error("cred.uid missing")
        val fsuid = btf.memberOffset("cred", "fsuid") ?: error("cred.fsuid missing")
        val permitted = btf.memberOffset("cred", "cap_permitted") ?: error("cred.cap_permitted missing")
        val effective = btf.memberOffset("cred", "cap_effective") ?: error("cred.cap_effective missing")
        val bset = btf.memberOffset("cred", "cap_bset") ?: error("cred.cap_bset missing")
        assertEquals(0x4, uid); assertEquals(0x1c, fsuid); assertEquals(0x30, permitted)
        assertEquals(0x38, effective); assertEquals(0x40, bset)
        assertEquals(0xb0, btf.sizeOf("cred"))

        // 旧值 0x1c/0x38 是 raw fsuid/cap_effective：写到 fsuid/fsgid 与 effective，permitted/bset 仍为 0。
        val old = unlinkImage(0x1c, 0x38)
        assertEquals(0L, le32(old, permitted))
        assertEquals(0L, le32(old, bset))
        val oldEff = le32(old, effective)
        assertEquals(0L, oldEff and (1L shl 7)) // CAP_SETUID
        assertEquals(0L, oldEff and (1L shl 6)) // CAP_SETGID

        // 修正值 0x2c/0x3c 是未对齐 qword 起点：高 dword 分别落 permitted/bset 的低 32 位。
        val fixed = unlinkImage(0x2c, 0x3c)
        assertEquals(0xffffffc0L, le32(fixed, permitted))
        assertEquals(0xffffffc0L, le32(fixed, bset))
        assertEquals(0L, le32(fixed, effective)) // effective 由后续 raise_effective 从 permitted 提升
        assertTrue(le32(fixed, permitted) and (1L shl 7) != 0L)
        assertTrue(le32(fixed, permitted) and (1L shl 6) != 0L)
    }

    @Test fun unverified515ProfilesKeepHistoricalDraftValuesAndAreBlocked() {
        for (token in blocked515) {
            val p = profile(token)
            assertEquals("0", p["chain2_enabled"])
            assertEquals("0", p["cred_write_targets_verified"])
            assertEquals("0", p["uhid_waitq_layout_verified"])
            // 保留旧草稿值，明确不作为已证实目标；不要用 6.1 BTF 盲填 5.15。
            assertEquals("0x4", p["cred_uid_off"])
            assertEquals("0x1c", p["cred_fsuid_off"])
            assertEquals("0x38", p["cred_caps_off"])
            assertEquals("0x1170", p["uhid_waitq_off"])
        }
    }

    @Test fun onlyUnverified515ProfilesAreBlockedAndBothLaunchersHonorMarker() {
        val files = assetDir("payload/ek53361/profiles").listFiles { f -> f.name.endsWith(".profile") }!!
        assertEquals(21, files.size)
        val blocked = files.filter { it.readText().lineSequence().any { l -> l.trim() == "chain2_enabled=0" } }
        assertEquals(blocked515.map { "ek53361-$it.profile" }.toSet(), blocked.map { it.name }.toSet())
        val chain = asset("payload/ek53361/ek53361_chain.sh").readText()
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        val guard = "^chain2_enabled[[:space:]]*=[[:space:]]*0[[:space:]]*$"
        assertTrue(chain.contains(guard))
        assertTrue(post.contains(guard))
        assertTrue(chain.contains("EK53361_RESULT=R9 ok=0 why=profile_chain2_blocked"))
        assertTrue(chain.contains("exit 8"))
        assertTrue(post.contains("SIG_PRIM=blocked"))
        assertTrue(post.contains("EK53361_SIG_PRIM=blocked_unverified_profile"))
        // 主链在解析地址/含模块检查等实质动作前拦截（只需早于首个 MGR 检查和 engine 调用）。
        assertTrue(chain.indexOf("profile_chain2_blocked") < chain.indexOf("MGR=\${EK53361_MGR:-}"))
        // post 在 EK-53361-SIG 命令替换之前拦截。
        assertTrue(post.indexOf("EK53361_SIG_PRIM=blocked_unverified_profile") < post.indexOf("EK-53361-SIG\" --profile"))
    }

    @Test fun chainRefusesToRunTwiceAtOnceOnTheSharedUafSurface() {
        val chain = asset("payload/ek53361/ek53361_chain.sh").readText()
        // 两路并发打同一条 UAF 链会互踩 uaf_progress / credchild_*，2026-12-17 真机掉线即此形态。
        assertTrue(chain.contains("/data/local/tmp/ek53361-run.lock"))
        assertTrue(chain.contains("EK53361_RESULT=R12 ok=0 why=busy_another_run"))
        assertTrue(chain.contains("EK53361_RESULT=R12 ok=0 why=lock_unavailable"))
        // holder pid 还活着才拒跑（kill -0）；已死（含重启残留）才就地把锁接管。
        assertTrue(chain.contains("kill -0 "))
        assertTrue(chain.contains("/pid"))
        // 锁必须在拿管理器包名、动引擎之前就生效。
        assertTrue(chain.indexOf("ek53361-run.lock") < chain.indexOf("MGR="))
        assertTrue(chain.indexOf("ek53361-run.lock") < chain.indexOf("--wtarg credleak"))
        // 正常退出 / 被打断都要释放，否则下一次永远 busy。
        assertTrue(chain.contains("EXIT"))
        assertTrue(chain.contains("INT TERM HUP"))
    }
    @Test fun slideReachesTheDeviceBeforeTheChildCanLaunchPost() {
        val chain = asset("payload/ek53361/ek53361_chain.sh").readText()
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        // 9.73x（2026-12-17 23:59 真机）：go marker 是 post.sh 的唯一启动开关。slide 若晚于它落盘，
        //   post.sh 进 bindko 时读不到 slide → EK53361_BIND_SKIPPED=1 no-slide-or-ksyms →
        //   256 个 UND 符号未绑定 → finit_module 回 ENOENT（loadko rc=-1）→ R6 ksud_not_loaded。
        assertTrue(chain.contains("EK53361_SLIDE_FILE="))
        assertTrue(chain.indexOf("EK53361_SLIDE_FILE=") < chain.indexOf("EK53361_GO_MARKER="))
        assertTrue(chain.contains("/data/local/tmp/ek53361_slide"))
        // 占位符拼错的 "$D.slide" 曾让候选里永远少一个真路径。
        assertFalse(chain.contains("D.slide"))
        // post.log 在落 ksu.done 之前是 0600 root 属主：轮询必须 -r 先判，否则每 tick 刷一行 Permission denied。
        assertTrue(chain.contains("if [ -r "))
        // post.sh 侧不能只靠自己抢跑：等最多 6 s，再从引擎日志 grep 兜底。
        assertTrue(post.contains("_slide_pick()"))
        assertTrue(post.contains("EK53361_SLIDE_WAIT="))
        assertTrue(post.contains("EK53361_SLIDE=0x[0-9a-f]*"))
        assertTrue(post.indexOf("_slide_pick()") < post.indexOf("EK53361_BIND_SKIPPED="))
    }
}
