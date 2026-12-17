package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 53361 修复验收：管理器 so 门槛、post 模板转义、profile 元数据一致性、候选状态命名。 */
class Ek53361ReadinessTest {

    private fun asset(rel: String): File =
        listOf(
            "src/main/assets/$rel",
            "app/src/main/assets/$rel",
            "extract-kit/app/src/main/assets/$rel",
            "../app/src/main/assets/$rel",
        ).map { File(it) }.firstOrNull { it.exists() } // profiles 目录本身也需要解析
            ?: error("找不到资产 $rel，cwd=" + File(".").absolutePath)

    private fun cand(
        name: String,
        size: Long = 1_000_000L,
        elf: Boolean = true,
        ko: Boolean = false,
        late: Boolean = false,
        adb: Boolean = false,
    ) = Ek53361.ManagerSoCandidate("/data/app/~~x/base/lib/arm64/$name", size, elf, ko, late, adb)

    @Test fun unrelatedLargeSoNeverSelected() {
        val unrelated = cand("libfoo.so")
        assertEquals(1, Ek53361.managerSoScore(unrelated))
        assertNull(Ek53361.selectManagerSo(listOf(unrelated)))
        // 只靠名字（ksud +4 / kernelsu +3 / ksu +1）+ 体积 +1 永远到不了 8 分。
        for (n in listOf("libksud.so", "libkernelsu.so", "libksu.so")) {
            val c = cand(n)
            assertTrue("$n 不应达标", Ek53361.managerSoScore(c) < Ek53361.MIN_MANAGER_SO_SCORE)
            assertNull(Ek53361.selectManagerSo(listOf(c)))
        }
    }

    @Test fun realKsuEvidenceSelectsHighestScore() {
        val real = cand("libwlpnzczzls.so", ko = true, late = true, adb = true)
        assertEquals(14, Ek53361.managerSoScore(real))
        val renamed = cand("libksud.so", ko = true, late = true, adb = true)
        assertEquals(18, Ek53361.managerSoScore(renamed))
        val weak = cand("libother.so", late = true)
        assertEquals(6, Ek53361.managerSoScore(weak))
        assertEquals(renamed, Ek53361.selectManagerSo(listOf(weak, real, renamed)))
        // 合法命名但只有体积的普通 so 不入选
        assertNull(Ek53361.selectManagerSo(listOf(cand("libc++_shared.so", size = 2_500_000))))
    }

    @Test fun onlyElfUnderLibArm64Accepted() {
        val valid = cand("libksud.so", ko = true, late = true, adb = true)
        assertNull("非 ELF 即使分数高也不入选", Ek53361.selectManagerSo(listOf(valid.copy(elf = false))))
        assertNull(
            "非 arm64 目录不入选",
            Ek53361.selectManagerSo(listOf(valid.copy(path = "/data/app/base/lib/arm/libksud.so"))),
        )
        assertNull(
            "arm64 子目录不入选",
            Ek53361.selectManagerSo(listOf(valid.copy(path = "/data/app/base/lib/arm64/x/libksud.so"))),
        )
        assertNull(
            "不是 .so 不入选",
            Ek53361.selectManagerSo(listOf(valid.copy(path = "/data/app/base/lib/arm64/ksud"))),
        )
        assertTrue(Ek53361.isArm64SoPath("/data/app/~~abc==/pkg/lib/arm64/libksud.so"))
        assertFalse(Ek53361.isArm64SoPath("/data/app/base/lib/arm64/../arm/libksud.so"))
        assertFalse(Ek53361.isArm64SoPath("/data/app/base/lib/arm64"))
        // 同分取体积大的
        val big = valid.copy(size = 3_000_000L)
        assertEquals(big, Ek53361.selectManagerSo(listOf(valid, big)))
    }

    @Test fun scanParserReadsEvidenceAndRejectsGarbage() {
        val out = buildString {
            append("garbage line\n")
            append("1 1 1 1 612000 /data/app/~~x/base/lib/arm64/libwlpnzczzls.so\n")
            append("0 1 1 1 900000 /data/app/~~x/base/lib/arm64/libfake.so\n")
            append("1 0 0 0 600000 /data/app/~~x/base/lib/arm/libother.so\n")
        }
        val list = Ek53361.parseManagerSoScan(out)
        assertEquals(3, list.size)
        val real = list[0]
        assertEquals("/data/app/~~x/base/lib/arm64/libwlpnzczzls.so", real.path)
        assertTrue(real.elf && real.hasKernelsuKo && real.hasLateLoad && real.hasAdbKsud)
        assertEquals(real, Ek53361.selectManagerSo(list))
    }

    @Test fun renderPostNeutralisesNewlinesAndQuotesPerPosition() {
        val tpl = "MGR=__MGR__\nKSO=__KSU_SO__\nKON=__KON__\nKERNEL=__KERNEL__\n"
        val hostilePkg = "com.x'; rm -rf / #\nid"
        val hostileSo = "/tmp/a'b\nc.so"
        val hostileKernel = "6.6.1'$(id)\n"
        val out = Ek53361.renderPost(tpl, hostilePkg, hostileSo, hostileKernel)
        val lines = out.split('\n')
        assertEquals(5, lines.size) // 三个恶意输入都没有引入新的行
        assertEquals("MGR='com.xrm-rfid'", lines[0])
        assertEquals("KSO='/tmp/a'\\''bc.so'", lines[1])
        assertEquals("KON=", lines[2])
        assertEquals("KERNEL='6.6.1id'", lines[3])
        assertFalse(out.contains("rm -rf"))
        assertFalse(out.contains("$(id)"))
        assertFalse(out.contains("#\nid"))
        // 转义结果自身是单个 shell word：首尾单引号成对，内部单引号序列为 '\''
        assertEquals("'a'\\''b'", Ek53361.shSingleQuote("a'b"))
        assertEquals("'0123456789'", Ek53361.shSingleQuote("0123456789"))
    }

    @Test fun realPostTemplateHasRawPlaceholdersAndIndependentGate() {
        val sh = asset("payload/ek53361/ek53361_post.sh").readText()
        assertTrue(sh.contains("MGR=__MGR__"))
        assertTrue(sh.contains("KSO=__KSU_SO__"))
        assertTrue(sh.contains("KON=__KON__"))
        assertTrue(sh.contains("KSU_MIN_SCORE=8"))
        assertTrue(sh.contains("ksu_elf_ok()"))
        assertTrue(sh.contains("ksu_score_of()"))
        assertTrue(sh.contains("7f454c46"))
        assertTrue(sh.contains("EK53361_KSUD_EXEC_FAIL=1"))
        assertTrue(sh.contains("[ ! -x /data/adb/ksud ]"))
        assertTrue(sh.contains("chmod 755 /data/adb/ksud"))
        assertTrue(sh.contains("CHMOD_RC"))
        assertTrue(sh.contains("LIBD=$(dirname \"\$APK\")/lib/arm64"))
        // 渲染真实模板：恶意输入不会产生裸换行/散落引号
        val hostilePkg = "com.x'; rm -rf / #\nid"
        val rendered = Ek53361.renderPost(sh, hostilePkg, "/data/app/x/lib/arm64/a'b.so", "6.6.1'\n")
        assertTrue(rendered.contains("MGR='com.xrm-rfid'"))
        assertTrue(rendered.contains("KSO='/data/app/x/lib/arm64/a'\\''b.so'"))
        // 真实 post 模板没有 __KERNEL__ 占位；渲染后也不能残留任何裸占位符
        assertFalse(sh.contains("__KERNEL__"))
        assertFalse(rendered.contains("__MGR__"))
        assertFalse(rendered.contains("__KSU_SO__"))
        assertTrue(rendered.contains("KON="))
    }

    @Test fun statusLabelsNeverCallUntestedProfileVerifiedOnDevice() {
        val untested = Ek53361Table.Entry("gdeadbeef0000", "6.6.1-test", "x.profile", tested = false)
        val label = Ek53361Table.statusLabel(untested)
        assertTrue(label.contains("未真机验证"))
        assertFalse(label.contains("本机实测通过"))
        val tested = untested.copy(tested = true)
        assertTrue(Ek53361Table.statusLabel(tested).contains("tested=true"))
        assertTrue(Ek53361Table.CANDIDATE_STATUS.contains("未真机验证"))
        assertFalse(Ek53361Table.CANDIDATE_STATUS.contains("实测"))
    }

    @Test fun everyTableEntryProfileReleaseMatchesMetadata() {
        assertTrue(Ek53361Table.ENTRIES.isNotEmpty())
        for (e in Ek53361Table.ENTRIES) {
            val f = asset("payload/ek53361/profiles/${e.file}")
            val rel = f.readLines().firstOrNull { it.startsWith("release=") }
            assertNotNull("${e.file} 缺 release 行", rel)
            assertEquals("${e.token} 的 release 元数据与表不一致", e.release, rel!!.removePrefix("release="))
        }
        // 三条历史上短后缀的必须修成表内全串
        assertEquals(
            "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
            Ek53361Table.forKernel("6.6.118-android15-8-g0908354dac1b-ab16143355-4k")?.release,
        )
        assertEquals(
            "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
            Ek53361Table.forKernel("6.6.139-android15-8-g160d27909d27-abogki586174352-4k")?.release,
        )
        assertEquals(
            "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
            Ek53361Table.forKernel("6.6.30-android15-8-g1717db422626-abogki388572729-4k")?.release,
        )
    }

    @Test fun everyProfileCarriesEngineWriteTargetsNotRawCredMembers() {
        val dir = asset("payload/ek53361/profiles")
        val profiles = dir.listFiles { f -> f.isFile && f.name.endsWith(".profile") }?.sortedBy { it.name }.orEmpty()
        assertTrue("profiles 目录为空: " + dir.absolutePath, profiles.isNotEmpty())
        for (f in profiles) {
            val kv = f.readLines().filter { it.contains('=') && !it.startsWith("#") }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
            // cred_uid_off 不是当前 capwrite 消费点，不能宣称成写目标；这里只锁定实际消费的两键。
            // 6.1 可用 BTF 证实：176B cred 的未对齐 qword 起点是 0x2c/0x3c；
            // 184B cred（6.6/6.12）对应 0x28/0x34/0x44 是保留的既有已验证组。
            // 5.15 两份没有可解析 BTF，整段 chain2 fail-closed，不能要求它们伪装成已验证值。
            if (kv["chain2_enabled"] == "0") {
                assertEquals(f.name + " must state unverified cred targets", "0", kv["cred_write_targets_verified"])
                assertEquals(f.name + " must state unverified waitq layout", "0", kv["uhid_waitq_layout_verified"])
                continue
            }
            val expected = when (kv["cred_req"]) {
                "176" -> Triple("0x24", "0x2c", "0x3c")
                "184" -> Triple("0x28", "0x34", "0x44")
                else -> error(f.name + " 未知 cred_req=" + kv["cred_req"])
            }
            assertEquals(f.name + " cred_fsuid_off", expected.second, kv["cred_fsuid_off"])
            assertEquals(f.name + " cred_caps_off", expected.third, kv["cred_caps_off"])
            // leak_anchor 读的是 waitq.head.next，比 wait_queue_head 基址多 8 字节；仅对未封锁 profile 检查。
            assertEquals(f.name + " uhid_waitq_off", "0x1178", kv["uhid_waitq_off"])
        }
    }
}
