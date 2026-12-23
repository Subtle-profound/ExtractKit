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
        // 9.737：内置表 28 条 —— 1 条上游发布 + 27 条本机按 D:/boot 官方镜像的 BTF/符号表推出来的。
        // 覆盖 5.15 / 6.1 / 6.6 / 6.12 四族；没有 boot 的 6.18.21-g5489049a8442 已删除，不留缺表 profile。
        val vivo = "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"
        val op = "6.18.21-android17-5-g5489049a8442-ab16881216-4k"
        val k66 = "6.6.118-android15-8-g554929766a0d-abogki544555896-4k"
        assertEquals("ek143204-pd2618-gdf8d34.json", Ek143204Table.forRelease(vivo)!!.file)
        assertNull("无 boot 的 6.18.21 不应留表项", Ek143204Table.forRelease(op))
        assertEquals("ek143204-554929766a0d.json", Ek143204Table.forRelease(k66)!!.file)
        assertEquals("ek143204-554929766a0d.json", Ek143204Table.forRelease(k66)!!.file)
        // 少一个字符 = 另一颗内核，必须 miss（上游 strcmp 语义，不做任何放宽）。
        assertNull(Ek143204Table.forRelease(vivo.dropLast(1)))
        // 只给到 build token 也不行。
        assertNull(Ek143204Table.forRelease("6.12.58-android16-6-gdf8d34cadbf7"))
        assertNull(Ek143204Table.forRelease(vivo + " "))
        assertNull(Ek143204Table.forRelease(""))
        assertNull("本机 5.15.180 是另一颗内核，HAN-Root 只给了参数表没给我们的符号", Ek143204Table.forRelease("5.15.180-android13-8-g1c54d617912d"))
        assertEquals("28 = 1 上游 + 27 本机生成", 28, Ek143204Table.ENTRIES.size)
        assertEquals("1 条上游发布", 1, Ek143204Table.upstreamCount())
        assertEquals("27 条本机生成", 27, Ek143204Table.generatedCount())
        assertEquals(
            "上游只剩 vivo PD2618 这一份",
            setOf("ek143204-pd2618-gdf8d34.json"),
            Ek143204Table.ENTRIES.filter { it.upstreamVerified }.map { it.file }.toSet(),
        )
        assertFalse("g5489 不在表里", Ek143204Table.ENTRIES.any { it.file.contains("g5489") })
        assertEquals("我们一台都没实测过", 0, Ek143204Table.ENTRIES.count { it.tested })
        // 四族都至少有一条，否则「适配」等于没做。
        val kmis = Ek143204Table.ENTRIES.map { it.release.substringBefore('-').split('.').take(2).joinToString(".") }.toSet()
        assertEquals("应覆盖 5.15/6.1/6.6/6.12", setOf("5.15", "6.1", "6.6", "6.12"), kmis)
        assertTrue("5.15 两条都该在表里", Ek143204Table.ENTRIES.count { it.release.startsWith("5.15.") } == 2)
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
            // verified 是上游字段：表里 upstreamVerified 怎么标，profile 里就得是什么。
            val wantV = if (e.upstreamVerified) "1" else "0"
            val gotV = Regex("\"verified\"\\s*:\\s*(\\d+)").find(body)?.groupValues?.get(1)
            assertEquals(e.file + " 的 verified 与表里 upstreamVerified 不一致", wantV, gotV)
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
        assertFalse(out.contains("__FINALIZE_SHA__"))
        assertFalse(out.contains("__STAGE_SHA__"))
        // 非 64 位小写 hex 一律清空：宁可让 run.sh 的 sha 校验失败，也不塞半个哈希进去。
        assertEquals("A=", Ek143204.renderRun("A=__UAR_SHA__", sha.uppercase(), sha, sha, sha))
        assertEquals("A=", Ek143204.renderRun("A=__FINALIZE_SHA__", sha, sha, sha, sha.dropLast(1)))
    }

    @Test
    fun runScriptKeepsItsGuards() {
        val sh = asset("payload/ek143204/ek143204_run.sh").readText()
        for (p in listOf("__UAR_SHA__", "__PROFILE_SHA__", "__STAGE_SHA__", "__FINALIZE_SHA__")) {
            assertTrue("缺占位符 " + p, sh.contains(p))
        }
        assertTrue(sh.contains("EK143204_RESULT=OK ok=1"))
        assertTrue(sh.contains("EK143204_RESULT=FAIL ok=0 why="))
        assertTrue("没有起 uar", sh.contains("--profile"))
        assertTrue("没有回收 uar", sh.contains("kill -9"))
        // 9.719：链内 post 已删，驱动只认 uar.log 四件套；/proc/modules 不再参与判定。
        assertTrue(sh.contains("EK_FINALIZE_SH"))
        assertTrue(sh.contains("export EXTRACTKIT_LOADER"))
        assertTrue(sh.contains("_ok()"))
        assertTrue(sh.contains("EK_FINALIZE=OK mode=") && sh.contains("enforce=1 registered=verified"))
        assertFalse("驱动不得读 /proc/modules 判成功", sh.contains("/proc/modules"))
        assertFalse("旧 post 已删", sh.contains("UAR_POST_SH=") || sh.contains("post.result"))
        // 9.683：uar 的失败点都是「打一行标记再死循环 pause()」，脚本必须边跑边把
        // 日志转出来，见到标记立刻收尾，而不是空等到 timeout。
        assertTrue("没有增量转 uar 日志", sh.contains("_stream") && sh.contains("[uar] "))
        assertTrue("没有补吐末行", sh.contains("_flush"))
        assertTrue("没有探终止标记", sh.contains("LEAK_FAIL") && sh.contains("CRED_LEAK_FAIL"))
        // 9.688（m11708）：uar 还原成上游字节后只剩上游自己的失败标记，脚本的早停正则
        // 必须覆盖它们；我们的 aux_pair_unavailable / FILTER_FAIL 专有改写已随之删掉。
        assertTrue("上游的写/验/门禁标记没进早停正则", sh.contains("WRITE_FAIL") && sh.contains("(VERIFY|GATE|VIEW)_FAIL"))
        assertFalse("aux_pair_unavailable 已随 9.684 插桩下架", sh.contains("aux_pair_unavailable"))
        assertFalse("FILTER_FAIL 已随 9.685 插桩下架", sh.contains("FILTER_FAIL"))
    }

    @Test
    fun driverOnlyHandsOffToUnifiedFinalizer() {
        val sh = asset("payload/ek143204/ek143204_run.sh").readText()
        assertTrue("必须交给统一收尾", sh.contains("EK_FINALIZE_SH=") && sh.contains("ek_finalize.sh"))
        assertTrue("装载器选项要透传", sh.contains("export EXTRACTKIT_LOADER="))
        assertTrue("没有带 stage", sh.contains("EXTRACTKIT_STAGE="))
        assertFalse("驱动不得自己写 enforce", sh.contains("> /sys/fs/selinux/enforce"))
        assertFalse("驱动不得装载", sh.contains("insmod") || sh.contains("finit_module"))
        assertFalse("驱动不得自己注册", sh.contains("manager add") || sh.contains("EXTRACTKIT_REGISTER_ONLY="))
    }

    @Test
    fun uarIsAStaticAarch64Executable() {
        val b = asset("payload/ek143204/uar").readBytes()
        // uar 以上游 67,625 B 源码为底，裁掉链内旧 late-load 段、
        // 改为实测 uid=0+permissive 后 fork/exec 统一 finalizer；静态 aarch64 字节数 335,440。
        assertEquals(337488, b.size)
        assertEquals(0x7f, b[0].toInt() and 0xff)
        assertEquals(69, b[1].toInt())
        assertEquals(2, b[4].toInt() and 0xff)                       // ELFCLASS64
        assertEquals(2, (b[16].toInt() and 0xff) or ((b[17].toInt() and 0xff) shl 8))   // ET_EXEC
        assertEquals(183, (b[18].toInt() and 0xff) or ((b[19].toInt() and 0xff) shl 8)) // EM_AARCH64
        val text = String(b, Charsets.ISO_8859_1)
        assertFalse("不该依赖动态链接器", text.contains("linker64"))
        assertTrue("缺少上游标记", text.contains("CVE-2026-143204"))
        // 9.688（m11708）：uar 已还原成上游字节 —— 9.683–9.687 的门禁取证、横扫摘要、
        // 热过滤器自适应全是我们的插桩，已随之下架；上游自己在失败点打标记后 park，
        // 这里改成钉上游那几条标记，同时反向保证我们的调试串不会再被塞回二进制。
        // 链内旧 lateload 段下架后，漏洞失败点与统一收尾标记必须都在。
        assertTrue("缺凭据泄漏标记", text.contains("CRED_LEAK_FAIL"))
        assertTrue("缺泄漏标记", text.contains("LEAK_FAIL"))
        assertTrue("缺窗口失败标记", text.contains("CHAIN_FAIL"))
        assertTrue("缺收尾失败标记", text.contains("FINALIZER_FAIL"))
        assertTrue("缺统一收尾交接路径", text.contains("EK_FINALIZE_SH"))
        assertTrue("缺窗口强证据", text.contains("[+] window verified: uid=0 euid=0 enforce=0"))
        assertTrue("缺交接回执", text.contains("[+] uid=0 enforce=0 handoff verified"))
        assertTrue("缺 ready", text.contains("[+] ksu ready"))
        assertFalse("不得残留链内旧 late-load", text.contains("ksu_late_load"))
        assertFalse(
            "9.683–9.687 的插桩串不该回来",
            text.contains("[!] gate a=") || text.contains("UAR_LEAK_SWEEP_MAX") || text.contains("UAR_FILTER_INSNS") ||
                text.contains("[*] hot filter") || text.contains("FILTER_FAIL"),
        )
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
    fun upstreamProfilesAgreeOnSkbGeometry() {
        // 独立交叉校验：HAN-Root（Origins-Eternity，Apache-2.0）的 kernel_params 表把 sk_buff 的
        // sk / destructor / fclone 写成 24 / 96 / 126；我们 28 份 profile 由各镜像的 BTF 推出来也是这三个数。
        // 一条是手写常量表、一条是 BTF 解析，两条独立路径对上，说明 skb_* 这组偏移没串行。
        // sizeof(sk_buff) 则随 KMI 变（5.15=232、部分 6.6=240、6.1/6.12/6.18=248），所以只钉自洽关系。
        for (e in Ek143204Table.ENTRIES) {
            val body = asset(Ek143204Table.assetPath(e)).readText()
            fun num(k: String) = Regex("\"" + k + "\"\\s*:\\s*(\\d+)").find(body)!!.groupValues[1].toLong()
            assertTrue(e.file + " skb_sk_off 与 HAN-Root 表不符", num("skb_sk_off") == 24L)
            assertTrue(e.file + " skb_destructor_off 与 HAN-Root 表不符", num("skb_destructor_off") == 96L)
            assertTrue(e.file + " skb_fclone_byte_off 与 HAN-Root 表不符", num("skb_fclone_byte_off") == 126L)
            // uar.c 的几何自检靠这两项：fake sk_buff 整个塞进 448 B 的 txopt 缓冲。
            val skb2 = num("fclones_skb2_off")
            assertTrue(e.file + " sizeof(sk_buff)=" + skb2 + " 不在 232/240/248 三档里", skb2 in setOf(232L, 240L, 248L))
            assertTrue(e.file + " fclones_ref_off 应为 2*sizeof(sk_buff)", num("fclones_ref_off") == skb2 * 2)
            assertTrue(e.file + " skb_truesize_off 应为 skb2-16", num("skb_truesize_off") == skb2 - 16)
            assertTrue(e.file + " skb_users_off 应为 skb2-12", num("skb_users_off") == skb2 - 12)
            assertTrue(e.file + " txopt_size 应为 64", num("txopt_size") == 64L)
        }
        // phle_kobj_delta：上游 vivo 6.12.58 记 3424（kprobe 用 kobj - delta 取门字），其余 profile 一律 0。
        for (e in Ek143204Table.ENTRIES) {
            val want = if (e.file == "ek143204-pd2618-gdf8d34.json") 3424 else 0
            val got = Regex("\"phle_kobj_delta\"\\s*:\\s*(\\d+)")
                .find(asset(Ek143204Table.assetPath(e)).readText())!!.groupValues[1].toInt()
            assertEquals(e.file + " 的 phle_kobj_delta", want, got)
        }
    }

    @Test
    fun noHeavyArtifactsAreShipped() {
        val files = dir("payload/ek143204").walkTopDown().filter { it.isFile }.toList()
        // 9.737：旧链内 post 已删；uar 335,440 B + 驱动脚本 + 28 份内置 profile = 30 个文件。
        assertEquals("uar + 驱动脚本 + 28 份 profile", 30, files.size)
        assertEquals(
            "profile 份数必须与内置表条数一致（多一份是死资产，少一份 Gate 会误拒）",
            Ek143204Table.ENTRIES.size,
            files.count { it.parentFile?.name == "profiles" },
        )
        assertTrue("143204 资产总量超 420 KB", files.sumOf { it.length() } < 420_000L)
        assertTrue(
            "不该随包 BTF / ksyms / ko",
            files.none { it.name.endsWith(".btf") || it.name.endsWith(".ko") || it.name.startsWith("ksyms") },
        )
    }
}
