package com.extractkit.app

import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.654 CVE-2026-53361 additive adaptation regression (host-only, no device).
 * Static: g142-only gates, old profiles untouched, embedded tool == asset, evidence thresholds.
 * Dynamic: the LLPATCH ELF64/.symtab/.rela.init.text branch-repair *specification* is re-implemented
 * here as an independent Kotlin oracle and exercised on synthetic ARM64 ET_REL fixtures.
 */
class Ek53361AdaptiveTest {
    private val token = "g142ddad31e60"

    private fun asset(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel", "extract-kit/app/src/main/assets/$rel")
            .map(::File).firstOrNull { it.isFile } ?: error("missing asset $rel")

    private fun assetDir(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel", "extract-kit/app/src/main/assets/$rel")
            .map(::File).firstOrNull { it.isDirectory } ?: error("missing asset dir $rel")

    /** 只给测试用的 fixture：不进 APK（LLPATCH 工具以 base64 内嵌在 post.sh 里，随包那份是 258 KB 死重）。 */
    private fun fixture(rel: String): File =
        listOf("src/test/resources/$rel", "app/src/test/resources/$rel", "extract-kit/app/src/test/resources/$rel")
            .map(::File).firstOrNull { it.isFile } ?: error("missing fixture $rel")

    private fun sha(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private val post: String by lazy { asset("payload/ek53361/ek53361_post.sh").readText() }

    private fun idx(s: String, from: Int = 0): Int {
        val i = post.indexOf(s, from)
        assertTrue("missing anchor in post.sh: $s", i >= 0)
        return i
    }

    private fun keys(text: String): Map<String, String> =
        text.lines().filter { !it.trimStart().startsWith("#") && it.contains('=') }
            .associate { val at = it.indexOf('='); it.substring(0, at).trim() to it.substring(at + 1).trim() }

    // ---------------------------------------------------------------- static gates
    @Test
    fun onlyG142EnablesLlmPatch_oldProfilesHaveNoAdaptiveKeys() {
        val dir = assetDir("payload/ek53361/profiles")
        val profiles = dir.listFiles { f -> f.name.endsWith(".profile") }!!.sortedBy { it.name }
        assertTrue("expected >= 21 profiles, got ${profiles.size}", profiles.size >= 21)
        var g142 = 0
        for (f in profiles) {
            val t = f.readText()
            if (f.name == "ek53361-$token.profile") {
                g142++
                val k = keys(t)
                assertEquals("1", k["llpatch_enabled"])
                // 9.66x: registration is delegated to the manager's own ksud late-load, so the
                // old adaptive_registration switch is gone from every profile, g142 included.
                assertEquals(null, k["adaptive_registration"])
            } else {
                assertFalse("old profile must not enable llpatch: ${f.name}", t.contains("llpatch_enabled"))
                assertFalse("old profile must not carry adaptive keys: ${f.name}", t.contains("adaptive_registration"))
            }
        }
        assertEquals(1, g142)
        // post.sh keeps the llpatch gate on the audited g142 token, and has no registration switch at all
        assertTrue(post.contains("if [ \"\$_ad_tok\" = \"g142ddad31e60\" ]; then"))
        assertTrue(post.contains("LLPATCH_ENABLED=0"))
        assertTrue(post.contains("[ \"\$_ad_llp\" = \"1\" ] && LLPATCH_ENABLED=1"))
        assertEquals("adaptive registration switch must be gone", 0, post.split("ADAPTIVE_REG").size - 1)
        assertEquals("adaptive_registration must not be read anywhere", 0, post.split("adaptive_registration").size - 1)
    }

    @Test
    fun llpatchBlockStaysGatedOnAdaptFlag_registrationBlockHasNoGate() {
        val gateB = "if [ \"\$ADAPT\" = 1 ] && [ \"\$LLPATCH_ENABLED\" = 1 ]; then"
        assertEquals("llpatch gate must appear exactly once", 1, post.split(gateB).size - 1)
        assertTrue(post.contains("LLPATCH=absent\n" + gateB))
        // 9.66x: 3.6 / 3.7 must run for every manager, so neither may sit behind a gate of its own
        val iLate = idx("# ---- 3.6)")
        val iDyn = idx("# ---- 3.7)")
        val reg = post.substring(iLate, idx("# ---- 4)", iDyn))
        assertTrue(reg.contains("late-load --kmi"))
        assertTrue(reg.contains("dynamic set-uid"))
        assertFalse("registration must not be gated on the adapt token", reg.contains("\$ADAPT"))
        assertFalse("registration must not be gated on a profile switch", reg.contains("ADAPTIVE_REG"))
    }

    @Test
    fun llpatchIsPlacedAfterPatchkoAndBeforeLoad_andUsesCandidateCopy() {
        val iAdapt = idx("EK53361_ADAPT=")
        val iBlack = idx("EK53361_MODULE_BLACKLIST=")
        val iState = idx("EK53361_LLPATCH_STATE=")
        val iLoad = idx("LOAD_OUT=\$(\"\$ENGINE\" loadko \"\$KO\"")
        assertTrue(post.substring(0, iAdapt).contains("patchko"))
        assertTrue(iBlack < iAdapt && iAdapt < iState && iState < iLoad)
        // the patcher only reads \$KO and writes the candidate; adoption replaces the KO variable only after verification
        assertTrue(post.contains("LLP_OUT=\$(\"\$LLTOOL\" patch \"\$KO\" \"\$LLWORK\" 2>&1)"))
        assertTrue(post.contains("LLP_VER=\$(\"\$LLTOOL\" verify \"\$KO\" \"\$LLWORK\" 2>&1)"))
        assertTrue(post.contains("KO=\$LLWORK"))
        assertTrue(post.contains("EK53361_LLPATCH_ADOPTED=1 orig=\$KO_LL_ORIG patched=\$KO sig_state=\$SIGN_STATE"))
        assertTrue(post.contains("applied_but_unverified"))
        assertTrue(post.contains("EK53361_LLPATCH_REASON=sig_policy state=\$SIGN_STATE"))
        assertTrue(post.contains("EK53361_LLPATCH_REASON=verify_failed vrc=\$LL_VRC"))
        assertTrue(post.contains("[ \"\$LL_GOT_SHA\" = \"\$LL_WANT_SHA\" ] && [ \"\$LL_ORIG_SHA\" = \"\$LL_WANT_ORIG\" ] && [ \"\$LL_GOT_SHA\" != \"\$LL_ORIG_SHA\" ]"))
        assertTrue(post.contains("LLPATCH=absent"))
        assertTrue(post.contains("LLPATCH=reject"))
        assertTrue(post.contains("LLPATCH=applied_but_unverified"))
        assertTrue(post.contains("EK53361_LLPATCH_TOOL=hash_mismatch_or_missing got=\${TOOL_SHA:-none}"))
    }

    @Test
    fun embeddedPatcherIsTheShippedAsset_andCarriesG142KernelSuBranchRepair() {
        val marker = "cat > \"\$D/llpatch.b64\" <<'EKLLPATCH_B64_EOF'\n"
        val start = post.indexOf(marker)
        assertTrue(start >= 0)
        val bodyStart = start + marker.length
        val end = post.indexOf("\nEKLLPATCH_B64_EOF\n", bodyStart)
        assertTrue(end > bodyStart)
        val body = post.substring(bodyStart, end)
        assertTrue("base64 must be wrapped at <= 76 columns", body.lines().all { it.length <= 76 })
        val decoded = Base64.getMimeDecoder().decode(body)
        val tool = fixture("EK-53361-LLPATCH").readBytes()
        assertTrue("embedded base64 must decode to the shipped asset", decoded.contentEquals(tool))
        val m = Regex("LLPATCH_CONST_SHA=([0-9a-f]{64})").find(post)
        assertTrue(m != null)
        assertEquals(sha(tool), m!!.groupValues[1])
        assertEquals(sha(decoded), m.groupValues[1])
        // ELF64 LE EM_AARCH64 image (ET_EXEC static build), not a host script
        assertEquals(0x7F, tool[0].toInt() and 0xff); assertEquals('E'.code, tool[1].toInt())
        assertEquals('L'.code, tool[2].toInt()); assertEquals('F'.code, tool[3].toInt())
        assertEquals(2, tool[4].toInt()); assertEquals(0xB7, tool[18].toInt() and 0xff)
        assertTrue(tool.size > 100_000)
    }

    @Test
    fun managerRegistrationIsSinglePath_lateLoadThenBestEffortSetUid() {
        val iLat = idx("say \"EK53361_LATELOAD=\$LATELOAD\"")
        val iDyn = idx("# ---- 3.7)", iLat)
        val iEnd = idx("EK53361_DYNREG=\$DYNREG pkg=", iDyn)
        assertTrue(iLat < iDyn && iDyn < iEnd)
        // (a) 登记正路只有一条：管理器自己的 ksud late-load，并告诉它包名
        assertTrue(post.contains("late-load --kmi '\$KSU_KMI' --package-name '\$MGR'\$LL_ALLOW"))
        assertEquals("ko must no longer be sniffed for a dynamic-manager section", 0, post.split("grep -c dynamic_manager").size - 1)
        // (b) 9.679（照参考套件 4.5 重写）：3.7 只是 best-effort，跳过原因只描述环境
        for (r in listOf("EK53361_DYNREG_SKIP_REASON=bad_pkg", "EK53361_DYNREG_SKIP_REASON=setup_not_ok",
                         "EK53361_DYNREG_SKIP_REASON=not_permissive_window", "EK53361_DYNREG_SKIP_REASON=no_ksud",
                         "EK53361_DYNREG_SKIP_REASON=no_su_or_uid", "reason=no_su", "reason=no_packages_list",
                         "reason=uid_unavailable", "reason=mode_already_world_readable", "reason=already_crowned")) {
            assertTrue("missing skip reason $r", post.contains(r))
        }
        for (gone in listOf("standard_ksud_install", "unknown_manager", "no_dynamic_help", "pl_mode_unreadable", "pl_chmod_failed")) {
            assertFalse("brand / packages.list based gate must be gone: $gone", post.contains(gone))
        }
        // (c) uid 走 su 里的 cmd package list -U；set-uid 调用只作证据
        assertTrue(post.contains("-c \"/system/bin/cmd package list packages -U \$MGR\""))
        assertTrue(post.contains("\$KSUD dynamic set-uid \$MGR_UID"))
        assertTrue(post.contains("EK53361_DYNSETUID_RC=\$DYN_SETUID_RC"))
        // (d) 非 0 rc 只是证据，绝不是链路失败
        assertTrue(post.contains("DYNREG=setuid_rc_nonzero"))
        // (e) registered 只由「crowning 行数严格增加」推出；轮询在外层 bash 里数，不塞进 su
        assertTrue(post.contains("if [ \"\$_cnt1\" -gt \"\$_cnt0\" ]; then _hit=1; break; fi"))
        assertTrue(post.contains("EK53361_CROWN_HIT=\$_hit round=\$_i before=\$_cnt0 after=\$_cnt1"))
        assertTrue(post.contains("while [ \"\$_i\" -lt 10 ]; do"))
        assertTrue(post.contains("grep -Fc \"uid=\$_want\""))
        assertFalse("还在用参考套件的 pkg(uid=) 匹配串", post.contains("Crowning manager: \$MGR(uid="))
        assertFalse("旧轮询函数还在", post.contains("mgr_crown_poll"))
        assertEquals(1, post.split("DYNREG=registered").size - 1)
        val iReg = idx("if [ \"\$_hit\" = 1 ]; then", iDyn)
        val iStop = idx("-c \"/system/bin/am force-stop \$MGR\"", iReg)
        assertTrue("crowned 之后没有 force-stop 清缓存", iStop > iReg)
    }

    @Test
    fun packagesListWindowUsesSuAndSealsNothing() {
        // 9.679：借窗只在「内核明确没认领」时开；stat/chmod/恢复全走 su —— post 子进程的 cred 是
        //   finit_module 调用者快照，裸 chmod 在 9.678 真机上是 window_failed reason=chmod_denied mode=640。
        assertTrue("借窗没有恢复函数", post.contains("mgr_pl_restore()"))
        assertTrue("EXIT trap 没带 mode 恢复", post.contains("trap 'mgr_pl_restore; restore_enforcing' EXIT"))
        assertTrue("信号 trap 没带 mode 恢复", post.contains("trap 'mgr_pl_restore; restore_enforcing; exit 143' INT TERM HUP"))
        assertFalse("还在裸 chmod", post.contains("chmod 0644 \"\$PLF\""))
        val iChmod = idx("-c \"chmod 0644 \$PLF\"")
        val iRegMode = idx("MGR_PLF=\"\$PLF\"; MGR_PLM=\"\$_pm\"")
        assertTrue("没有先登记原 mode", iRegMode > 0 && iRegMode < iChmod)
        assertTrue("借窗后没有调用恢复", post.indexOf("mgr_pl_restore", iChmod) > iChmod)
        // 已经 crowned 的不许再借窗（elif 短路在 chmod 之前）
        val iCrowned = idx("elif [ \"\$MGR_STATE\" = \"crowned\" ]; then")
        assertTrue("crowned 短路出现在 chmod 之后", iCrowned < iChmod)
        // 窗口只在确认 644 之后才开；开不了就只报证据，不改链路结论
        assertTrue(post.contains("reason=chmod_denied mode=\$_pm now=\${_now:-unknown} via=\$MGR_SU"))
        assertTrue(post.contains("EK53361_MGR_PL_WINDOW=open file=\$PLF was=\$_pm now=644 via=\$MGR_SU uid=\$MGR_UID (restore guaranteed)"))
        // 3.7 段只是过程 + 证据：不落 finish、不看 adapt 开关、不写链路裁决
        val iDyn = idx("# ---- 3.7)")
        val block = post.substring(iDyn, idx("# ---- 3.7d)", iDyn))
        assertFalse("registration block must not seal the chain", block.lines().any { it.trim() == "finish" })
        assertFalse("registration block must not read the adapt switch", block.contains("ADAPT"))
        assertTrue(block.contains("never gate the chain"))
        assertTrue(block.contains("EK53361_MGR_RETRY_FINAL="))
    }
    @Test
    fun signatureForcedDevice_defersAdoptionUntilSigReadbackSuccess() {
        val iCaseAllow = idx("allow|toggleable)")
        val iPend = idx("force|lockdown)")
        val iSigOk = idx("EK53361_SIG_PRIM=off_ok")
        val iAdopt = idx("if [ \"\$LLPATCH\" = \"pending\" ]; then", iPend)
        val iSigBranch = idx("if [ \"\$SIG_AFTER\" = \"0\" ] || [ \"\$SIG_AFTER\" = \"N\" ]; then")
        val iSigFailBranch = idx("SIG_PRIM=failed", iSigOk)
        // allow/toggleable arm is unchanged and still adopts immediately inside block B
        assertTrue(iCaseAllow < iPend)
        val allowArm = post.substring(iCaseAllow, iPend)
        assertTrue(allowArm.contains("KO=\$LLWORK") && allowArm.contains("LLPATCH=ok") && allowArm.contains("EK53361_LLPATCH_ADOPTED=1 orig=\$KO_LL_ORIG patched=\$KO sig_state=\$SIGN_STATE"))
        // force/lockdown: verified candidate is kept as pending, never deleted or swapped into KO here
        val pendArm = post.substring(iPend, idx(";;", iPend))
        assertTrue(pendArm.contains("LLPATCH=pending"))
        assertTrue(pendArm.contains("LLPATCH_PENDING=1") && pendArm.contains("LLPATCH_PEND_SHA=\$LL_GOT_SHA"))
        assertTrue(pendArm.contains("EK53361_LLPATCH_PENDING=1 state=\$SIGN_STATE patched=\$LLWORK"))
        assertTrue(!pendArm.contains("rm -f") && !pendArm.contains("KO=\$LLWORK") && !pendArm.contains("LLPATCH=ok"))
        // SIG readback-success branch: SIGN_STATE=allow is set first, then pending is re-verified and adopted
        assertTrue(iSigBranch < iSigOk && iSigOk < iAdopt && iAdopt < iSigFailBranch)
        val sigOkBranch = post.substring(iSigBranch, iSigFailBranch)
        val iLowered = sigOkBranch.indexOf("SIGN_STATE=allow")
        val iAdoptInBranch = sigOkBranch.indexOf("if [ \"\$LLPATCH\" = \"pending\" ]; then")
        assertTrue(iLowered >= 0 && iAdoptInBranch > iLowered)
        // adoption requires a fresh verify run: rc=0, verify_ok, candidate sha == verified pending sha,
        // KO still hashes to the verified original, and candidate differs from original
        val iReverify = idx("PEND_VER=\$(\"\$LLTOOL\" verify \"\$KO\" \"\$LLWORK\" 2>&1)", iAdopt)
        val iPendSha = idx("PEND_SHA=", iAdopt)
        val iKoSwap = idx("KO=\$LLWORK", iAdopt)
        val iLoad2 = idx("LOAD_OUT=\$(\"\$ENGINE\" loadko \"\$KO\"", iAdopt)
        assertTrue(iAdopt < iReverify && iReverify < iPendSha && iPendSha < iKoSwap && iKoSwap < iLoad2)
        val adoptGateStart = idx("if [ \"\$PEND_VRC\" -eq 0 ]", iReverify)
        val adoptGate = post.substring(adoptGateStart, iKoSwap)
        for (need in listOf("\"\$PEND_VRC\" -eq 0", "^EK53361_LLPATCH=verify_ok", "\"\$PEND_SHA\" = \"\$LLPATCH_PEND_SHA\"", "\"\$PEND_ORIG\" = \"\$LL_ORIG_SHA\"", "\"\$PEND_SHA\" != \"\$PEND_ORIG\"")) assertTrue(adoptGate.contains(need))
        // verify failure at adoption removes the candidate and never swaps KO
        val adoptTail = post.substring(iKoSwap, iLoad2)
        assertTrue(adoptTail.contains("LLPATCH=applied_but_unverified") && adoptTail.contains("rm -f \"\$LLWORK\"") && adoptTail.contains("verify_failed_at_adoption"))
        // pending that was never lifted is finalized after the load block: no adoption, candidate dropped, state downgraded
        val iLift = idx("sig_policy_not_lifted")
        assertTrue(iLift > iLoad2)
        val iFinalBlock = post.lastIndexOf("if [ \"\$LLPATCH\" = \"pending\" ]; then", iLift)
        val finalBlock = post.substring(iFinalBlock, iLift)
        assertTrue(finalBlock.contains("LLPATCH=applied_but_unverified") && finalBlock.contains("rm -f \"\$D/manager-ll.ko\""))
        assertTrue(!finalBlock.contains("KO=\$LLWORK") && !finalBlock.contains("LLPATCH=ok"))
        // exactly two KO swap sites exist in the whole post: allow/toggleable arm and SIG-success pending arm
        val koSwapCount = post.lines().count { it.trim() == "KO=\$LLWORK" }
        assertEquals(2, koSwapCount)
        // the old catch-all must still downgrade force/unknown states that were never verified, and notice only runs inside ADAPT gates
        assertTrue(post.contains("EK53361_LLPATCH_REASON=sig_policy state=\$SIGN_STATE"))
    }

    // ---------------------------------------------------------------- independent LLPATCH oracle
    private data class Ref(val rc: Int, val why: String = "", val off: Int = -1, val old: Int = 0, val neu: Int = 0)
    private data class Sec(val name: String, val type: Int, val off: Int, val size: Int, val link: Int, val info: Int, val entsize: Int)
    private data class Sym(val name: String, val shndx: Int, val value: Long, val size: Long)
    private data class Rel(val ro: Long, val sym: Int, val ty: Int)
    private data class Fix(val patternWord: Int? = null, val extraGetReloc: Boolean = false, val dupKsu: Boolean = false,
                        val dropRela: Boolean = false, val extraWordDiff: Boolean = false, val corruptNext: Int? = null)

    private fun r16(b: ByteArray, o: Int): Int = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)
    private fun r32(b: ByteArray, o: Int): Int = r16(b, o) or (r16(b, o + 2) shl 16)
    private fun r64(b: ByteArray, o: Int): Long = (r32(b, o).toLong() and 0xffffffffL) or (r32(b, o + 4).toLong() shl 32)

    private class Le { val o = ByteArrayOutputStream()
        fun u16(v: Int) { o.write(v and 0xff); o.write((v shr 8) and 0xff) }
        fun u32(v: Int) { u16(v and 0xffff); u16((v ushr 16) and 0xffff) }
        fun u64(v: Long) { u32(v.toInt()); u32((v ushr 32).toInt()) }
        fun bytes(): ByteArray = o.toByteArray() }

    private fun shdr(name: Int, type: Int, flags: Long, off: Int, size: Int, link: Int, info: Int, align: Int, entsize: Int): ByteArray {
        val l = Le(); l.u32(name); l.u32(type); l.u64(flags); l.u64(0); l.u64(off.toLong()); l.u64(size.toLong()); l.u32(link); l.u32(info); l.u64(align.toLong()); l.u64(entsize.toLong()); return l.bytes()
    }

    private val strtab = "\u0000kernelsu_init\u0000getenforce\u0000setenforce\u0000".toByteArray(Charsets.US_ASCII)
    private val offKsu = strtab.indexOf("kernelsu_init".toByteArray()[0])
    private fun strIdx(n: String): Int { val pat = ("\u0000" + n + "\u0000").toByteArray(Charsets.US_ASCII); outer@ for (i in 0..strtab.size - pat.size) { for (j in pat.indices) if (strtab[i + j] != pat[j]) continue@outer; return i + 1 }; error("str $n") }
    private val shstr = "\u0000.init.text\u0000.symtab\u0000.strtab\u0000.rela.init.text\u0000.shstrtab\u0000".toByteArray(Charsets.US_ASCII)
    private fun shIdx(n: String): Int = String(shstr, Charsets.ISO_8859_1).indexOf("\u0000" + n + "\u0000") + 1

    private fun symEnt(name: Int, info: Int, shndx: Int, value: Long, size: Long): ByteArray {
        val l = Le(); l.u32(name); l.o.write(info); l.o.write(0); l.u16(shndx); l.u64(value); l.u64(size); return l.bytes()
    }
    private fun relEnt(ro: Long, sym: Int, ty: Int, addend: Long = 0): ByteArray {
        val l = Le(); l.u64(ro); l.u64((sym.toLong() shl 32) or ty.toLong()); l.u64(addend); return l.bytes()
    }
    private fun bl(from: Int, to: Int): Int = 0x94000000.toInt() or (((to - from) shr 2) and 0x03FFFFFF)
    private fun tbnzW0(imm14: Int): Int = 0x37000000 or (imm14 shl 5)

    /** ELF64 LE ET_REL EM_AARCH64: kernelsu_init @0 size 0x40: bl getenforce; tbnz w0,#0,+0x30; mov w0,#1; bl setenforce; ret@0x30 */
    private fun fixture(x: Fix = Fix()): ByteArray {
        val initOff = 64; val initSize = 0x40
        val w = IntArray(initSize / 4) { 0xD503201F.toInt() } // nop
        w[0] = 0xD503201F.toInt()
        w[1] = bl(4, 0x20)
        w[2] = x.patternWord ?: tbnzW0(10)
        w[3] = 0x52800020
        w[4] = bl(0x10, 0x20)
        if (x.extraWordDiff) w[0] = 0xD503201F.toInt() xor 0x001F0000 // extra differing word (label padding changed)
        w[12] = 0xD65F03C0.toInt() // ret
        if (x.corruptNext != null) w[2] = x.corruptNext
        val init = Le(); for (v in w) init.u32(v)
        val strOff = initOff + initSize
        val syms = ArrayList<ByteArray>()
        syms.add(symEnt(0, 0, 0, 0, 0))
        syms.add(symEnt(strIdx("kernelsu_init"), 0x12, 1, 0, initSize.toLong()))
        if (x.dupKsu) syms.add(symEnt(strIdx("kernelsu_init"), 0x12, 1, 0, initSize.toLong()))
        val getSym = syms.size; syms.add(symEnt(strIdx("getenforce"), 0x10, 0, 0, 0))
        val setSym = syms.size; syms.add(symEnt(strIdx("setenforce"), 0x10, 0, 0, 0))
        val symOff = (strOff + strtab.size + 7) and 7.inv()
        val symSize = syms.size * 24
        val rels = ArrayList<ByteArray>()
        rels.add(relEnt(4, getSym, 283))
        if (x.extraGetReloc) rels.add(relEnt(0x18, getSym, 283))
        rels.add(relEnt(0x10, setSym, 283))
        val relOff = symOff + symSize
        val relSize = rels.size * 24
        val shstrOff = relOff + relSize
        val shOff = (shstrOff + shstr.size + 7) and 7.inv()
        val shnum = 6
        val h = Le()
        for (b in byteArrayOf(0x7F, 0x45, 0x4C, 0x46)) h.o.write(b.toInt())
        h.o.write(2); h.o.write(1); h.o.write(1); h.o.write(0); for (i in 0 until 8) h.o.write(0)
        h.u16(1); h.u16(0xB7); h.u32(1); h.u64(0); h.u64(0); h.u64(shOff.toLong()); h.u32(0); h.u16(64); h.u16(0); h.u16(0); h.u16(64); h.u16(shnum); h.u16(5)
        val pre = h.bytes(); require(pre.size == 64)
        val out = ByteArray(shOff + shnum * 64)
        fun put(at: Int, src: ByteArray) { System.arraycopy(src, 0, out, at, src.size); if (at == 16) throw AssertionError() }
        System.arraycopy(pre, 0, out, 0, 64)
        System.arraycopy(init.bytes(), 0, out, initOff, initSize)
        System.arraycopy(strtab, 0, out, strOff, strtab.size)
        var a = symOff; for (s in syms) { System.arraycopy(s, 0, out, a, s.size); a += s.size }
        a = relOff; for (r in rels) { System.arraycopy(r, 0, out, a, r.size); a += r.size }
        System.arraycopy(shstr, 0, out, shstrOff, shstr.size)
        val hdrs = listOf(
            ByteArray(64),
            shdr(shIdx(".init.text"), 1, 6, initOff, initSize, 0, 0, 4, 0),
            shdr(shIdx(".symtab"), 2, 0, symOff, symSize, 3, 1, 8, 24),
            shdr(shIdx(".strtab"), 3, 0, strOff, strtab.size, 0, 0, 1, 0),
            if (x.dropRela) ByteArray(64) else shdr(shIdx(".rela.init.text"), 4, 0x40, relOff, relSize, 2, 1, 8, 24),
            shdr(shIdx(".shstrtab"), 3, 0, shstrOff, shstr.size, 0, 0, 1, 0))
        a = shOff; for (s in hdrs) { System.arraycopy(s, 0, out, a, s.size); a += s.size }
        return out
    }

    private fun refPlan(b: ByteArray): Ref {
        if (b.size < 64 || b[0].toInt() != 0x7F || b[1] != 'E'.code.toByte() || b[2] != 'L'.code.toByte() || b[3] != 'F'.code.toByte() || b[4].toInt() != 2 || b[5].toInt() != 1) return Ref(-1, "not_elf64_le")
        if (r16(b, 16) != 1 || r16(b, 18) != 0xB7) return Ref(-1, "not_aarch64_rel")
        val shoff = r64(b, 0x28); val shnum = r16(b, 0x3C); val shstrndx = r16(b, 0x3E); val shentsize = r16(b, 0x3A)
        if (shnum == 0 || shnum > 4096 || shstrndx >= shnum || shentsize != 64 || shoff < 0 || shoff + shnum * 64L > b.size) return Ref(-1, "bad_shdr_table")
        val secs = (0 until shnum).map { i -> val o = (shoff + i * 64L).toInt(); Sec("", r32(b, o + 4), (r64(b, o + 24)).let { if (it < 0 || it > b.size) return Ref(-1, "bad_sh_offset"); it.toInt() }, r64(b, o + 32).let { if (it < 0 || it > b.size) return Ref(-1, "bad_sh_size"); it.toInt() }, r32(b, o + 40), r32(b, o + 44), r64(b, o + 56).toInt()) }
        val shstrSec = secs[shstrndx]
        if (shstrSec.type != 3 || shstrSec.off + shstrSec.size > b.size) return Ref(-1, "bad_shstrtab")
        val shstr = String(b, shstrSec.off, shstrSec.size, Charsets.ISO_8859_1)
        fun nm(secOff: Int, nameOff: Int): String { if (nameOff < 0 || nameOff >= shstr.length) return ""; val e = shstr.indexOf('\u0000', nameOff); return shstr.substring(nameOff, if (e < 0) shstr.length else e) }
        val named = secs.mapIndexed { i, s -> Pair(i, s.copy(name = nm(s.off * 0 + secs[i].off, r32(b, (shoff + i * 64L).toInt())))) }
        val namedMap = named.toMap()
        val initEntries = named.filter { it.second.name == ".init.text" && it.first != 0 }
        if (initEntries.size != 1) return Ref(-1, "init_text_count_${initEntries.size}")
        val initIdx = initEntries[0].first; val init = initEntries[0].second
        if (init.type != 1 || init.size <= 0 || init.size % 4 != 0 || init.off + init.size > b.size) return Ref(-1, "bad_init_text")
        val symEntries = named.filter { it.second.type == 2 && it.first != 0 }
        if (symEntries.size != 1) return Ref(-1, "symtab_count_${symEntries.size}")
        val symIdx = symEntries[0].first; val symtab = symEntries[0].second
        if (symtab.entsize != 24 || symtab.size % 24 != 0 || symtab.off + symtab.size > b.size || symtab.link <= 0 || symtab.link >= shnum) return Ref(-1, "bad_symtab")
        val strSec = secs[symtab.link]
        if (strSec.type != 3 || strSec.off + strSec.size > b.size) return Ref(-1, "bad_sym_strtab")
        val relaEntries = named.filter { it.second.type == 4 && it.second.info == initIdx && it.first != 0 }
        if (relaEntries.size != 1) return Ref(-1, "rela_count_${relaEntries.size}")
        val rela = relaEntries[0].second
        if (rela.link != symIdx || rela.entsize != 24 || rela.size % 24 != 0 || rela.off + rela.size > b.size) return Ref(-1, "bad_rela")
        val names = String(b, strSec.off, strSec.size, Charsets.ISO_8859_1)
        val symCnt = symtab.size / 24
        val syms = (0 until symCnt).map { i -> val o = symtab.off + i * 24; val no = r32(b, o); val end = names.indexOf('\u0000', if (no < names.length) no else 0); Sym(if (no < names.length && end >= 0) names.substring(no, end) else "", r16(b, o + 6), r64(b, o + 8), r64(b, o + 16)) }
        val ksu = syms.withIndex().filter { it.value.name == "kernelsu_init" }
        if (ksu.size != 1) return Ref(-1, "kernelsu_init_count_${ksu.size}")
        val ks = ksu[0].value
        if (ks.shndx != initIdx || ks.value < 0 || ks.size <= 0 || ks.value + ks.size > init.size || ks.value % 4L != 0L) return Ref(-1, "bad_kernelsu_init_symbol")
        fun undef(n: String): List<Int> = syms.withIndex().filter { it.value.name == n && it.value.shndx == 0 }.map { it.index }
        val gets = undef("getenforce"); if (gets.size != 1) return Ref(-1, "getenforce_symbol_count_${gets.size}")
        val sets = undef("setenforce"); if (sets.size != 1) return Ref(-1, "setenforce_symbol_count_${sets.size}")
        val rels = (0 until rela.size / 24).map { i -> val o = rela.off + i * 24; val info = r64(b, o + 8); Rel(r64(b, o), (info ushr 32).toInt(), (info and 0xffffffffL).toInt()) }
        data class Cand(val ro: Int, val word: Int, val tbnz: Int, val target: Int)
        val cands = ArrayList<Cand>()
        for (r in rels) {
            if (r.ty != 283 || r.sym != gets[0] || r.ro < ks.value || r.ro + 8 > ks.value + ks.size) continue
            if (r.ro % 4L != 0L) return Ref(-1, "getenforce_reloc_unaligned")
            val ro = r.ro.toInt(); val word = r32(b, init.off + ro)
            if (word and 0xFC000000.toInt() != 0x94000000.toInt()) return Ref(-1, "getenforce_site_not_bl")
            val nw = r32(b, init.off + ro + 4)
            if (nw and 0xFFF8001F.toInt() != 0x37000000) return Ref(-1, "next_not_tbnz_w0_b0")
            var imm14 = (nw ushr 5) and 0x3FFF; if (imm14 and 0x2000 != 0) imm14 -= 0x4000
            if (imm14 <= 0) return Ref(-1, "imm14_not_forward")
            val target = ro + 8 + imm14 * 4
            if (target <= ro + 7 || target >= init.size || target % 4 != 0) return Ref(-1, "branch_target_out_of_range")
            cands.add(Cand(ro, word, nw, target))
        }
        if (cands.isEmpty()) return Ref(1, "no_getenforce_call_in_kernelsu_init")
        if (cands.size > 1) return Ref(-1, "ambiguous_getenforce_site")
        val c = cands[0]
        val setHits = ArrayList<Long>()
        for (r in rels) {
            if (r.ty != 283 || r.sym != sets[0]) continue
            if (r.ro < c.ro + 8 || r.ro > c.ro + 0x40 || r.ro + 4 > init.size || r.ro % 4L != 0L) continue
            val ro = r.ro.toInt()
            val prev = r32(b, init.off + ro - 4); val word = r32(b, init.off + ro)
            if (prev != 0x52800020 || word and 0xFC000000.toInt() != 0x94000000.toInt() || ro >= c.target) continue
            setHits.add(r.ro)
        }
        if (setHits.size != 1) return Ref(-1, "setenforce_site_count_${setHits.size}")
        val nw = c.tbnz and 0x01000000.inv()
        if (nw != (c.tbnz and 0x01000000.inv()) || nw and 0xFFF8001F.toInt() != 0x36000000) return Ref(-1, "new_not_tbz_w0_b0")
        if (((nw ushr 5) and 0x3FFF) != ((c.tbnz ushr 5) and 0x3FFF)) return Ref(-1, "imm14_changed")
        return Ref(0, "", init.off + c.ro + 4, c.tbnz, nw)
    }

    /** mirrors the C diff4_reason: compare aligned 32-bit words, not differing byte values. */
    private fun refDiff(a: ByteArray, b: ByteArray): Ref {
        if (a.size != b.size || a.size < 4 || a.size % 4 != 0) return Ref(-1, "size_mismatch")
        val diffs = ArrayList<Int>()
        for (i in 0 until a.size step 4) if (r32(a, i) != r32(b, i)) diffs.add(i)
        if (diffs.isEmpty()) return Ref(-1, "no_instruction_word_diff")
        if (diffs.size > 1) return Ref(-1, "more_than_one_instruction_word_diff")
        val o = diffs[0]; val ow = r32(a, o); val nw = r32(b, o)
        if (ow and 0xFFF8001F.toInt() != 0x37000000) return Ref(-1, "orig_not_tbnz_w0_b0")
        if (nw != (ow and 0x01000000.inv())) return Ref(-1, "new_not_exact_bit24_clear")
        if (nw and 0xFFF8001F.toInt() != 0x36000000) return Ref(-1, "new_not_tbz_w0_b0")
        if (((ow ushr 5) and 0x3FFF) != ((nw ushr 5) and 0x3FFF)) return Ref(-1, "imm14_changed")
        return Ref(0, "", o, ow, nw)
    }

    private fun apply(b: ByteArray, r: Ref): ByteArray {
        val out = b.copyOf(); val l = Le(); l.u32(r.neu); val nw = l.bytes(); for (i in 0 until 4) out[r.off + i] = nw[i]; return out
    }

    // ---------------------------------------------------------------- fixture behaviour
    @Test
    fun correctArm64Fixture_exactlyOneInstructionWordChanges_tbnzBecomesTbz() {
        val orig = fixture()
        val p = refPlan(orig)
        assertEquals(0, p.rc)
        val initOff = 64
        assertEquals(initOff + 8, p.off) // tbnz lives right after the bl getenforce at init+4
        assertEquals(0x37000140, p.old) // tbnz w0,#0,+40
        assertEquals(0x36000140, p.neu) // tbz  w0,#0,+40
        assertEquals(0x36000000, p.neu and 0xFFF8001F.toInt())
        assertEquals((p.old ushr 5) and 0x3FFF, (p.neu ushr 5) and 0x3FFF)
        val patched = apply(orig, p)
        val changed = orig.indices.filter { orig[it] != patched[it] }
        assertEquals("exactly one byte may differ (bit24: 0x37 -> 0x36)", listOf(p.off + 3), changed)
        assertEquals(0x37, orig[p.off + 3].toInt() and 0xff); assertEquals(0x36, patched[p.off + 3].toInt() and 0xff)
        val d = refDiff(orig, patched)
        assertEquals(0, d.rc); assertEquals(p.off, d.off); assertEquals(p.old, d.old); assertEquals(p.neu, d.neu)
        assertNotEquals(sha(orig), sha(patched))
        // every other instruction word, all section headers and the ELF header stay bit-identical
        assertEquals(0x01000000, (p.old xor p.neu))
    }

    @Test
    fun wrongOrAmbiguousElfInputs_areRejectedWithoutProducingAPatch() {
        // wrong branch form at the site (tbnz with b5 set / arbitrary word)
        assertEquals(-1, refPlan(fixture(Fix(patternWord = 0x37000150))).rc)
        assertEquals(-1, refPlan(fixture(Fix(patternWord = 0x36000140))).rc) // already tbz: not the known tbnz form
        assertEquals(-1, refPlan(fixture(Fix(patternWord = 0x34000140))).rc) // cbz w0
        assertEquals(-1, refPlan(fixture(Fix(corruptNext = 0x37000141))).rc) // tbnz x1, not w0
        // missing section / missing symbols
        assertEquals(-1, refPlan(fixture(Fix(dropRela = true))).rc)
        assertEquals(-1, refPlan(ByteArray(64)).rc)
        assertEquals(-1, refPlan(fixture(Fix(dupKsu = true))).rc)
        assertEquals(-1, refPlan(fixture(Fix(extraGetReloc = true))).rc)
        // truncated ELF must never plan
        val good = fixture(); assertEquals(-1, refPlan(good.copyOf(96)).rc)
        for (bad in listOf(fixture(Fix(patternWord = 0x37000150)), fixture(Fix(extraGetReloc = true)))) {
            val r = refPlan(bad); assertTrue(r.rc < 0); assertTrue(r.why.isNotEmpty()); assertEquals(-1, r.off)
        }
    }

    @Test
    fun kernelWithoutLinkToGetenforce_isAbsentNotPatched() {
        // turn the getenforce relocation into a non-CALL26 type: no candidate site, absent verdict
        val b = fixture()
        // locate the rela entry for ro=4 and change its type from 283 to 282 (ADRP) in place
        val shoff = r64(b, 0x28).toInt(); val relaOff = r64(b, shoff + 4 * 64 + 24).toInt()
        val info = r64(b, relaOff + 8); val l = Le(); l.u64(((info ushr 32) shl 32) or 282L); val nb = l.bytes(); for (i in 0 until 8) b[relaOff + 8 + i] = nb[i]
        val r = refPlan(b)
        assertEquals(1, r.rc); assertEquals("no_getenforce_call_in_kernelsu_init", r.why); assertEquals(-1, r.off)
    }

    @Test
    fun diffOracle_countsInstructionWordsNotDifferingByteValues() {
        val orig = fixture(); val p = refPlan(orig); val patched = apply(orig, p)
        assertEquals(0, refDiff(orig, patched).rc) // only one byte value differs (0x37 vs 0x36)
        assertEquals(-1, refDiff(orig, orig).rc)
        val two = patched.copyOf(); two[3] = (two[3].toInt() xor 0x01).toByte() // second word changed
        val d = refDiff(orig, two); assertEquals(-1, d.rc); assertEquals("more_than_one_instruction_word_diff", d.why)
        val tail = patched.copyOf(); tail[patched.size - 1] = (tail[patched.size - 1].toInt() xor 0x01).toByte()
        assertEquals("more_than_one_instruction_word_diff", refDiff(orig, tail).why)
        val half = patched.copyOf(); half[0] = (half[0].toInt() xor 0x01).toByte() // only 1 word, but wrong word
        val dh = refDiff(orig, half); assertTrue(dh.rc < 0); assertNotEquals(0, dh.rc)
        // wrong replacement: bit24 not cleared, or imm14 altered
        val w = Le(); w.u32(0x36000160); val wrongImm = patched.copyOf(); for (i in 0 until 4) wrongImm[p.off + i] = w.bytes()[i]
        assertEquals("new_not_exact_bit24_clear", refDiff(orig, wrongImm).why)
        val w2 = Le(); w2.u32(0x37000140); val notCleared = patched.copyOf(); for (i in 0 until 4) notCleared[p.off + i] = w2.bytes()[i]
        assertEquals(-1, refDiff(orig, notCleared).rc)
    }
}
