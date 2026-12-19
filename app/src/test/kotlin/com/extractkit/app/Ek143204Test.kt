package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.682：第五条链（CVE-2026-143204）的内置表、profile 资产、两个 shell 脚本与 uar 二进制。
 *
 * 这条链的失败模式和其他四条不同：profile 里的 release 必须与 `uname -r` **逐字相同**
 * （上游 profile.c 用 strcmp），差一个字符 uar 就直接拒跑，所以这里第一件事就是钉住
 * 「只认全串、不认前缀/KMI」。其余三条钉的是资产与脚本本身的完整性。
 */
class Ek143204Test {

    private fun asset(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel")
            .map { File(it) }.firstOrNull { it.isFile }
            ?: error("找不到 assets/$rel，cwd=" + File(".").absolutePath)

    private fun dir(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel")
            .map { File(it) }.firstOrNull { it.isDirectory }
            ?: error("找不到 assets/$rel，cwd=" + File(".").absolutePath)

    @Test
    fun tableMatchesOnlyExactRelease() {
        val kernel = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
        val hit = Ek143204Table.forRelease(kernel)
        assertNotNull("本机这颗 6.6.118 必须在表内", hit)
        assertEquals("ek143204-554929766a0d.json", hit!!.file)
        // 少一个字符 = 另一颗内核，必须 miss（上游 strcmp 语义，不做任何放宽）。
        assertNull(Ek143204Table.forRelease(kernel.dropLast(1)))
        // 只给到 build token 也不行。
        assertNull(Ek143204Table.forRelease("6.6.118-android15-8-g554929766a0d"))
        assertNull(Ek143204Table.forRelease(kernel + " "))
        assertNull(Ek143204Table.forRelease(""))
        assertEquals("表里 28 条", 28, Ek143204Table.ENTRIES.size)
        assertEquals(
            "release 不能重复（重复会让 strcmp 命中哪一份变得不确定）",
            Ek143204Table.ENTRIES.size,
            Ek143204Table.ENTRIES.map { it.release }.toSet().size,
        )
    }

    @Test
    fun everyEntryHasAProfileWithTheSameReleaseAndAllKeys() {
        val need = listOf(
            "format",
            "cve",
            "release",
            "arch",
            "label",
            "verified",
            "page_size",
            "slide_align",
            "slide_min",
            "slide_max",
            "heap_va_min",
            "heap_va_max",
            "sym_sock_ofree",
            "sym_anon_pipe_buf_ops",
            "sym_module_notify_list",
            "sym_selinux_state",
            "cred_uid_off",
            "cred_euid_off",
            "cred_securebits_off",
            "cred_cap_effective_off",
            "cred_cap_bset_off",
            "selinux_enforcing_off",
            "sk_omem_alloc_off",
            "tcp_ooo_queue_off",
            "tracepoint_funcs_off",
            "module_notify_head_off",
            "skb_sk_off",
            "skb_destructor_off",
            "skb_fclone_byte_off",
            "skb_truesize_off",
            "skb_users_off",
            "fclones_skb2_off",
            "fclones_ref_off",
            "binder_pid_off",
            "binder_cred_off",
            "binder_self_off",
            "binder_obj_align",
            "pipe_buffer_size",
            "pipe_buffer_ops_off",
            "txopt_size",
            "sym_tracepoint_sys_exit",
            "phle_kobj_delta",
        )
        for (e in Ek143204Table.ENTRIES) {
            val body = asset(Ek143204Table.assetPath(e)).readText()
            assertTrue(e.file + " 的 release 与表里不一致", body.contains("\"" + e.release + "\""))
            assertTrue(e.file + " 的 cve 字段不对", body.contains("CVE-2026-143204"))
            assertTrue(e.file + " 的 arch 字段不对", body.contains("\"arch\": \"arm64\""))
            assertFalse(e.file + " 标成了人工核过（verified=1）", body.contains("\"verified\": 1"))
            for (k in need) {
                assertTrue(e.file + " 缺字段 " + k, body.contains("\"" + k + "\""))
            }
        }
    }

    @Test
    fun renderRunFillsOnlySixtyFourLowerHex() {
        val tmpl = asset("payload/ek143204/ek143204_run.sh").readText()
        val sha = "0123456789abcdef".repeat(4)
        val out = Ek143204.renderRun(tmpl, sha, sha, sha, sha)
        assertEquals("四个占位符都要被替换", 4, Regex(sha).findAll(out).count())
        assertFalse(out.contains("__UAR_SHA__"))
        assertFalse(out.contains("__PROFILE_SHA__"))
        assertFalse(out.contains("__POST_SHA__"))
        assertFalse(out.contains("__STAGE_SHA__"))
        // 非 64 位小写 hex 一律清空：宁可让 run.sh 的 sha 校验失败，也不塞半个哈希进去。
        assertEquals("A=", Ek143204.renderRun("A=__UAR_SHA__", sha.uppercase(), sha, sha, sha))
        assertEquals("A=", Ek143204.renderRun("A=__POST_SHA__", sha, sha, sha.dropLast(1), sha))
    }

    @Test
    fun runScriptKeepsItsGuards() {
        val sh = asset("payload/ek143204/ek143204_run.sh").readText()
        for (p in listOf("__UAR_SHA__", "__PROFILE_SHA__", "__POST_SHA__", "__STAGE_SHA__")) {
            assertTrue("缺占位符 " + p, sh.contains(p))
        }
        assertTrue(sh.contains("EK143204_RESULT=OK ok=1"))
        assertTrue(sh.contains("EK143204_RESULT=FAIL ok=0 why="))
        assertTrue("没有起 uar", sh.contains("--profile"))
        assertTrue("没有把 post 交给 uar", sh.contains("UAR_POST_SH="))
        assertTrue("没有等 post.result", sh.contains("post.result"))
        assertTrue("没有回收 uar", sh.contains("kill -9"))
        assertTrue("模块判据丢了", sh.contains("grep -q ") && sh.contains("/proc/modules"))
        // 9.683：uar 的失败点都是「打一行标记再死循环 pause()」，脚本必须边跑边把
        // 日志转出来，见到标记立刻收尾，而不是空等到 timeout。
        assertTrue("没有增量转 uar 日志", sh.contains("_stream") && sh.contains("[uar] "))
        assertTrue("没有补吐末行", sh.contains("_flush"))
        assertTrue("没有探终止标记", sh.contains("LEAK_FAIL") && sh.contains("CRED_LEAK_FAIL"))
        assertTrue("没有把终止原因当 why", sh.contains("EARLY"))
        // 9.684：辅助 TCP 对连续失败是「准备阶段做不到」，不能混成 leak_fail。
        assertTrue("没有区分辅助对失败", sh.contains("aux_pair_unavailable"))
        // 9.685：过滤器全挂不上时 uar 打 FILTER_FAIL 后 park，脚本必须认这个标记。
        assertTrue("FILTER_FAIL 没进早失败正则", sh.contains("FILTER_FAIL"))
    }

    @Test
    fun postScriptRunsStageAsRoot() {
        val sh = asset("payload/ek143204/ek143204_post.sh").readText()
        assertTrue(sh.contains("trap _bye EXIT INT TERM HUP"))
        assertTrue(sh.contains("POST_ABORT=not_root"))
        assertTrue(sh.contains("POST_ABORT=stage_missing"))
        assertTrue(sh.contains("POST_DONE=1 live="))
        assertTrue("必须自己打开 permissive（stage 只负责恢复）", sh.contains("echo 0 > /sys/fs/selinux/enforce"))
        assertTrue("没有跑 stage", sh.contains("ksu_stage.sh"))
    }

    @Test
    fun uarIsAStaticAarch64Executable() {
        val b = asset("payload/ek143204/uar").readBytes()
        assertEquals(356504, b.size)
        assertEquals(0x7f, b[0].toInt() and 0xff)
        assertEquals(69, b[1].toInt())
        assertEquals(2, b[4].toInt() and 0xff)                       // ELFCLASS64
        assertEquals(2, (b[16].toInt() and 0xff) or ((b[17].toInt() and 0xff) shl 8))   // ET_EXEC
        assertEquals(183, (b[18].toInt() and 0xff) or ((b[19].toInt() and 0xff) shl 8)) // EM_AARCH64
        val text = String(b, Charsets.ISO_8859_1)
        assertFalse("不该依赖动态链接器", text.contains("linker64"))
        assertTrue("缺少上游标记", text.contains("CVE-2026-143204"))
        // 9.683：门禁取证与横扫摘要必须在二进制里（否则真机失败时还是一行 LEAK_FAIL）。
        assertTrue("缺门禁取证", text.contains("[!] gate a="))
        assertTrue("缺横扫摘要", text.contains("leak sweep exhausted"))
        assertTrue("缺横扫钳制开关", text.contains("UAR_LEAK_SWEEP_MAX"))
        // 9.684：Stage A 在 6.6.118 上 384 组全部 ENOMEM，必须先能说清是哪一步、
        // 以及多长的 classic BPF 才挂得上。
        assertTrue("缺建连自检", text.contains("[*] probe af_inet="))
        assertTrue("缺 optmem 派生上限", text.contains("filter_cap=") && text.contains("optmem="))
        assertTrue("缺辅助对早停结论", text.contains("aux pair failing at"))
        // 9.685：本机 4K 条热过滤器 attach ENOMEM（memlock 软上限 64 KiB，2K 条可挂），
        // 所以长度必须自适应，且全挂不上时要有一个能被 run.sh 认出的终判标记。
        assertTrue("缺过滤器长度自适应", text.contains("[*] hot filter try insns="))
        assertTrue("缺采用长度回显", text.contains("[*] hot filter insns="))
        // 9.686：should report the sweep schedule and how many rounds reached the usable gate.
        assertTrue("缺横扫日程回显", text.contains("[*] leak schedule"))
        assertTrue("缺 usable 计数", text.contains("usable="))
        assertTrue("缺过滤器终判标记", text.contains("FILTER_FAIL"))
        // 9.687：optmem 上限档自身也会 ENOMEM（严格小于），且每轮要挂两个 prog，
        // 探测必须成对挂载、带冷却重试，并显式报告建过滤器失败与全灭。
        assertTrue("缺成对挂载探测", text.contains("pair=1 attempt="))
        assertTrue("缺探测冷却可调", text.contains("UAR_FILTER_SLEEP_MS"))
        assertTrue("缺 build 拒绝日志", text.contains("[!] build_hot_filter rejected insns="))
        assertTrue("缺全灭日志", text.contains("[!] no attachable hot filter length"))
        assertFalse("filter_cap 行不应再带 err（自污染的合成探测已删）", text.contains("filter_cap=%u err=%d"))
        assertTrue("缺 memlock 抬升自检", text.contains("[*] memlock before="))
        assertTrue("缺强制长度开关", text.contains("UAR_FILTER_INSNS"))
    }

    @Test
    fun everyProfileIsStrictlyParseableAndGeometricallySane() {
        // 上游 profile.c 的字段先填 0xff… 再按 JSON 覆盖，最后逐键查 isset：
        // 写成 null 会走 "bad number" 或 "missing profile key" 两条硬错误，uar 直接拒跑。
        // 同时 uar.c:1584-1599 有几何自检，profile 不满足就 exit。
        for (e in Ek143204Table.ENTRIES) {
            val body = asset(Ek143204Table.assetPath(e)).readText()
            assertFalse(e.file + " 里有 null 字段", body.contains(": null") || body.contains(":null"))
            assertFalse(e.file + " 里有畸形键名（如 sym___tracepoint_sys_exit）", body.contains("___"))
            val keys = Regex("\"([a-z_0-9]+)\"\\s*:").findAll(body).map { it.groupValues[1] }.toList()
            assertEquals(e.file + " 键名重复", keys.size, keys.toSet().size)
            val num = Regex("\"([a-z_0-9]+)\"\\s*:\\s*(\\d+)").findAll(body)
                .associate { it.groupValues[1] to it.groupValues[2].toLong() }
            val txopt = num.getValue("txopt_size")
            val skb2 = num.getValue("fclones_skb2_off")
            val fref = num.getValue("fclones_ref_off")
            val users = num.getValue("skb_users_off")
            assertTrue(e.file + " txopt_size 超出 448 字节缓冲", txopt in 0..448)
            assertTrue(e.file + " txopt_size+448 超 kmalloc-512", txopt + 448 <= 512)
            assertTrue(e.file + " fake 结构放不进 txopt 缓冲", skb2 - txopt + users + 4 <= 448)
            assertTrue(e.file + " fclone_ref 放不进 txopt 缓冲", fref - txopt + 4 <= 448)
            assertTrue(e.file + " fake 结构不能整体落在 txopt 缓冲内", skb2 - txopt >= 0 && fref - txopt >= 0)
        }
    }

    @Test
    fun fiveFifteenProfileMatchesHanRootTable() {
        // 独立交叉校验：HAN-Root（Origins-Eternity，跑在同一颗 5.15.194 上）
        // exploit-src/kernel_params_194.h 里的 KP_ANON_PIPE_BUF_OPS / KP_SELINUX_STATE 与
        // 我们 find-kallsyms.py 解出来的值必须一致；它们是两条完全独立的解析路径。
        val body = asset("payload/ek143204/profiles/ek143204-d1cdcc28f0f7.json").readText()
        assertTrue("anon_pipe_buf_ops 与 HAN-Root 表不符", body.contains("\"sym_anon_pipe_buf_ops\": \"0xffffffc00a17fb90\""))
        assertTrue("selinux_state 与 HAN-Root 表不符", body.contains("\"sym_selinux_state\": \"0xffffffc00b4915f8\""))
        // 5.15 的结构偏移也由 BTF 解出，并与该表逐项对齐（skb_sk 24 / destructor 96 / fclone 126）。
        assertTrue(body.contains("\"skb_sk_off\": 24"))
        assertTrue(body.contains("\"skb_destructor_off\": 96"))
        assertTrue(body.contains("\"skb_fclone_byte_off\": 126"))
    }

    @Test
    fun noHeavyArtifactsAreShipped() {
        val files = dir("payload/ek143204").walkTopDown().filter { it.isFile }.toList()
        assertEquals("28 份 profile + uar + 两个脚本", 31, files.size)
        assertTrue("143204 资产总量超 430 KB", files.sumOf { it.length() } < 430_000L)
        assertTrue(
            "不该随包 BTF / ksyms / ko",
            files.none { it.name.endsWith(".btf") || it.name.endsWith(".ko") || it.name.startsWith("ksyms") },
        )
    }
}
