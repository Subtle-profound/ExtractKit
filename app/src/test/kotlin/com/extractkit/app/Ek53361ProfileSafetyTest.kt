package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** CVE-2026-53361 审计修复的定向回归：6.1 写槽、5.15 fail-closed、BTF 目标语义。 */
class Ek53361ProfileSafetyTest {
    // token -> cred_uid_off。g3cb4 是 maybe-dirty 调试构建（cred 头多 0x20 调试字段），其余为生产布局。
    private val fixed61 = linkedMapOf(
        "g3306a328b7be" to "0x4",
        "g8ad5c88ab453" to "0x4",
        "g3cb4124251e1" to "0x24",
        "gdb3dc12cc397" to "0x4",
    )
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
        for ((token, uidOff) in fixed61) {
            val p = profile(token)
            assertEquals(token, p["token"])
            assertEquals("0x2c", p["cred_fsuid_off"])
            assertEquals("0x3c", p["cred_caps_off"])
            assertEquals(token, uidOff, p["cred_uid_off"])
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
        assertEquals(30, files.size)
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
    @Test fun anEmptySlideLookupCanNeverReportItselfAsAbsent() {
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        val chain = asset("payload/ek53361/ek53361_chain.sh").readText()
        // 9.73y（2026-12-18 00:21 真机）：旧 _slide_pick 只判 [ -s "$f" ] 就 return 0。
        //   文件是目录 / 全空白 / tr 读失败时它输出空串却仍返回成功 → SLIDE 空、等待计数还是 0，
        //   于是只在日志里留一行 EK53361_SLIDE=absent、连 WAIT 都没有，真因被彻底藏住。
        //   现在任何通道的值都必须过 ^0x[0-9a-f]{6,} 才被采信。
        assertTrue(post.contains("_slide_ok()"))
        assertTrue(post.contains("0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*"))
        assertTrue(post.contains("if _slide_ok \"\$EK53361_SLIDE\""))
        // 三条通道都要留下来源，否则下次又只能靠猜。
        assertTrue(post.contains("SLIDE_SRC=env"))
        assertTrue(post.contains("SLIDE_SRC=file"))
        assertTrue(post.contains("SLIDE_SRC=log"))
        assertTrue(post.contains("src=\$SLIDE_SRC"))
        // absent 只能出现在有等待/有现场的行之后。
        assertTrue(post.contains("EK53361_SLIDE_DIAG env="))
        assertTrue(post.indexOf("EK53361_SLIDE_WAIT=") < post.lastIndexOf("EK53361_SLIDE=absent"))
        assertTrue(post.indexOf("EK53361_SLIDE_DIAG env=") > post.lastIndexOf("EK53361_SLIDE=absent"))
        // chain 侧两个固定名文件是唯一真通道；export 已被证明到不了已 fork 的 credchild（9.74）。
        assertTrue(chain.contains("EK53361_SLIDE_FILE=none"))
        assertFalse(chain.contains("export EK53361_SLIDE="))
        // loadko 的 why=unknown 以前吞掉了 ENOENT/ENOEXEC 这两个最常见的真因。
        assertTrue(post.contains("unbound_symbol_enoent"))
        assertTrue(post.contains("vermagic_or_crc_enoexec"))
        assertTrue(post.contains("EK53361_LOADKO_ENOENT=1 why=symbol"))
    }


    @Test fun aStalePostLogFromAnEarlierRunCanNeverBeReadAsThisRun() {
        val chain = asset("payload/ek53361/ek53361_chain.sh").readText()
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        // 9.74（sc-kotlin 审计）：chain 退出后 post.sh 仍可能活着，它继续用 >> "$L" 按路径追加；
        //   再点一次 → Ek53361 先 rm -rf $D → 旧 post.sh 下一条 say 把文件重建出来 →
        //   新链 grep 到上一轮的 EK53361_KSU_RESULT=OK → 本轮什么都没装却报成功。
        //   现在 post.sh 开头写一行本轮身份，chain 认不到就不许下结论。
        assertTrue(post.contains("EK53361_POST_START ts="))
        assertTrue(post.indexOf("say() {") < post.indexOf("EK53361_POST_START ts="))
        assertTrue(chain.contains("EK53361_POSTLOG_STALE=1"))
        assertTrue(chain.contains("EK53361_RESULT=R13 ok=0 why=postlog_not_from_this_run"))
        assertTrue(chain.indexOf("EK53361_POSTLOG_STALE=1") < chain.indexOf("KRES=$(grep -h 'EK53361_KSU_RESULT='"))
        // 两个 fallback 日志名（$D 不可写时 post.sh 会退到它们）也必须开跑前清掉。
        assertTrue(chain.contains("/data/local/tmp/ek53361_post.log"))
        assertTrue(chain.contains("/data/local/tmp/ek53361_post.pid.log"))
        // 轮询本身也要先认身份，否则 30 s stall 计数会被旧文件的白写掩盖。
        // 9.692：判据从「前缀存在」收紧成 ts >= 本轮 TS0（旧 post.log 也带同样的前缀）。
        assertTrue(chain.contains("if [ -r \"\$D/post.log\" ] && post_is_this_run \"\$D/post.log\"; then"))
    }

    @Test fun slideLookupDoesNotDependOnTrCharacterClasses() {
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        // 真机上 toybox tr 对 [:space:] 的处理不一致：不认就静默输出空串，
        //   旧 _slide_pick 于是「文件非空却读到空值」，正是 2026-12-18 00:21 那轮的形态。
        assertFalse(post.contains("tr -d \"[:space:]\""))
        assertTrue(post.contains("awk 'NR==1{print $1}'"))
        assertFalse(post.contains("tr -d '[:space:]'"))
    }

    @Test fun aReadFailureIsReportedAsUnreadableInsteadOfAbsent() {
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        val chain = asset("payload/ek53361/ek53361_chain.sh").readText()
        // 9.74a（sc-slide 定案）：chain 以 uid2000 + umask 077 写 slide ⇒ 0600 shell 属主；
        //   post.sh 的 uid0 子进程 cap_bset 没铺满 CAP_DAC_OVERRIDE(bit1，日志里 CapEff=…ff88)，
        //   DAC 照常生效 ⇒ open EACCES。旧 _slide_pick 只判 [ -s ] 就把「读失败」当成功。
        //   现在「存在但读不出」必须单独浮出来，否则事后只能看到一句 absent。
        assertTrue(post.contains("_slide_unread"))
        assertTrue(post.contains("EK53361_SLIDE_UNREADABLE="))
        assertTrue(post.indexOf("EK53361_SLIDE=absent") < post.indexOf("EK53361_SLIDE_UNREADABLE="))
        assertTrue(post.contains("EK53361_SLIDE_ID uid="))
        assertTrue(post.contains("openrc="))
        // 写者自己回读一次：不用等 post 侧塌成 absent 才知道写坏了。
        assertTrue(chain.contains("EK53361_SLIDE_READBACK="))
        assertTrue(chain.contains("chmod 0644 \"\$D/capwrite.log\""))
        assertTrue(chain.contains("\"\$D/safegate.log\" 2>/dev/null"))
    }

    @Test fun bindSkipAndLateloadNeverSwallowTheRealReason() {
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        // BIND_SKIPPED 不设 FAIL_WHY 时，最终只剩 LOADKO_WHY=unknown —— 2026-12-18 00:21 那轮正是如此。
        assertTrue(post.contains("BIND_WHY=bindko_"))
        assertTrue(post.contains("EK53361_LOADKO_WHY=\${FAIL_WHY:-\${BIND_WHY:-unknown}}"))
        // ksud late-load 会 daemonize，父进程 _exit(0)：那个 rc 与装载无关，不能当成功证据。
        assertTrue(post.contains("rc0_module_absent"))
        assertTrue(post.indexOf("if module_live; then LATELOAD=ok") < post.indexOf("LATELOAD=rc0_module_absent"))
    }

    @Test fun bindSkipSaysWhichInputIsMissing() {
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        // slide 缺 与 ksyms 缺 是两条不同故障，混成一句 no-slide-or-ksyms 会把人引去改错地方。
        assertTrue(post.contains("why=\${_bindwhy}"))
        assertTrue(post.indexOf("_bindwhy=slide_missing") < post.indexOf("EK53361_BIND_SKIPPED="))
    }

    @Test
    fun theEngineSideFailureModesAreNamedInsteadOfGuessed() {
        // 引擎事实（sc-engine 反汇编）：bindko 只按表把 .symtab 的 UND 钉成绝对地址，patchko 只翻 4 字节
        // （tbz→tbnz），两者都不碰 vermagic/__versions；ENOENT 在 openat 层打 "LOADKO=open_fail"，
        // 在 finit_module 层打 "LOADKO=rc="，前缀才是判别器。
        val post = asset("payload/ek53361/ek53361_post.sh").readText()
        assertTrue(post.contains("\"EK53361_LOADKO=open_fail\""))
        assertTrue(post.contains("FAIL_WHY=ko_open_enoent"))
        assertTrue(
            post.indexOf("EK53361_LOADKO_ENOENT=1 why=open") <
                post.indexOf("EK53361_LOADKO_ENOENT=1 why=symbol")
        )
        assertTrue(post.contains("EK53361_LOADKO_ENOEXEC_WHY ko_vermagic="))
        assertTrue(post.contains("kernel=\${REL:-unknown}"))
        // 表文法：引擎要「NAME 0xADDR」，/proc/kallsyms 是「ADDR TYPE NAME」，必须就地转序。
        assertTrue(post.contains("awk 'NF>=3 {printf \"%s 0x%s\\n\", $3, $1}' /proc/kallsyms"))
        assertFalse(post.contains("cat /proc/kallsyms > "))
        // 变量名笔误（SYMS 从未定义）会把诊断行打成 none。
        assertTrue(post.contains("syms=\${KS:-none}"))
    }
}
