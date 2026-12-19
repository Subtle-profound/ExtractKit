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
        assertEquals(350168, b.size)
        assertEquals(0x7f, b[0].toInt() and 0xff)
        assertEquals(69, b[1].toInt())
        assertEquals(2, b[4].toInt() and 0xff)                       // ELFCLASS64
        assertEquals(2, (b[16].toInt() and 0xff) or ((b[17].toInt() and 0xff) shl 8))   // ET_EXEC
        assertEquals(183, (b[18].toInt() and 0xff) or ((b[19].toInt() and 0xff) shl 8)) // EM_AARCH64
        val text = String(b, Charsets.ISO_8859_1)
        assertFalse("不该依赖动态链接器", text.contains("linker64"))
        assertTrue("缺少上游标记", text.contains("CVE-2026-143204"))
    }

    @Test
    fun noHeavyArtifactsAreShipped() {
        val files = dir("payload/ek143204").walkTopDown().filter { it.isFile }.toList()
        assertEquals("28 份 profile + uar + 两个脚本", 31, files.size)
        assertTrue("143204 资产总量超 400 KB", files.sumOf { it.length() } < 400_000L)
        assertTrue(
            "不该随包 BTF / ksyms / ko",
            files.none { it.name.endsWith(".btf") || it.name.endsWith(".ko") || it.name.startsWith("ksyms") },
        )
    }
}
