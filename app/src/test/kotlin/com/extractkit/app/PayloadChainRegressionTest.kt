package com.extractkit.app

import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Regression checks for the two log findings: stale 99235 engine and the lossy 99491 verdict. */
class PayloadChainRegressionTest {
    private fun bytes(path: String): ByteArray = File("src/main/$path").readBytes()
    private fun text(path: String): String = bytes(path).toString(Charsets.UTF_8)

    @Test fun bundled99235HarnessSupportsTheRootCommandBridgeWithoutAKo() {
        val bin = bytes("assets/payload/ek99235/ek99235")
        assertEquals(389136, bin.size)
        assertEquals(
            "5c7f9cb540f7804e8e5d51b94fbcdfc5a6c6e2b2e3db6fb3cf942f704c98c2b0",
            MessageDigest.getInstance("SHA-256").digest(bin).joinToString("") { "%02x".format(it) },
        )
        val literals = bin.toString(Charsets.ISO_8859_1)
        assertTrue(literals.contains("EK99235_CMD is required"))
        assertTrue(literals.contains("exec /system/bin/sh as uid "))
        assertTrue(literals.contains(" (SELinux permissive)"))
        assertFalse("载荷不得再自行装载 KO", literals.contains("finit_module"))
        assertFalse("载荷不得残留旧 cmd 协议", literals.contains("cmd status="))
        val wrapper = text("assets/payload/ek99235/ek99235_chain.sh")
        assertTrue(wrapper.contains("export CVE99235_MODE=cmd"))
        assertTrue(wrapper.contains("export CVE99235_CMD=\"sh \$STAGE\""))
        assertTrue(wrapper.contains("export CVE99235_PROFILE=\"\$PROF\""))
        assertTrue(wrapper.contains("KREL=\$(uname -r 2>/dev/null)"))
        assertTrue(wrapper.contains("export CVE99235_RELEASE=\"\$KREL\""))
        assertTrue(wrapper.contains("EK99235_RESULT=FAIL why=no_kernel_release"))
    }

    @Test fun liveModuleAloneNeverCertifies99235AndOnlyTheUnifiedFinalizerDoes() {
        val wrapper = text("assets/payload/ek99235/ek99235_chain.sh")
        val code = wrapper.lineSequence().filterNot { it.trimStart().startsWith("#") }.joinToString("\n")
        // m01483 最终口径：/proc/modules 有管理器模块或命中 [+] ksu ready 即成功；
        // 但单凭 already_live/旧标记不短路三步骤，模块观测只可作为最后一步的补充证据。
        assertFalse(code.contains("module_live"))
        assertFalse(code.contains("already_live"))
        assertTrue(code.contains("grep -qE '^(kernelsu|ksu|ksud|kernelsu_lkm|ksu_)"))

        assertTrue(wrapper.contains("export EXTRACTKIT_LOADER=\"\${EK99235_LOADER:-lateload}\""))
        assertTrue("loader 只允许 kopatch|lateload", wrapper.contains("kopatch|lateload) ;; *) echo \"EK99235_RESULT=FAIL why=bad_loader\""))
        assertTrue(wrapper.contains("export EK_FINALIZE_SH=\"\$STAGE\""))
        assertTrue("注册开关只由 finalizer 设置", wrapper.contains("unset EXTRACTKIT_REGISTER_ONLY EXTRACTKIT_ENFORCE_PATH EXTRACTKIT_PROBE_ONLY"))
        assertTrue(wrapper.contains("export CVE99235_CMD=\"sh \$STAGE\""))
        assertTrue("根窗口证据：harness 在 uid0+permissive 下 exec CMD", wrapper.contains("grep -qE '^exec /system/bin/sh as uid 0 \\(SELinux permissive\\)' \"\$D/harness.log\""))
        assertTrue("注册证据：finalizer 唯一 OK 行逐字匹配", wrapper.contains("grep -qxF \"EK_FINALIZE=OK mode=\$LOADER mgr=\$MGR enforce=1 registered=verified\" \"\$D/harness.log\""))
        assertTrue("只有两条证据同时成立才 OK", wrapper.contains("if [ \"\$_root\" = 1 ] && [ \"\$_fin\" = 1 ]; then"))
        assertTrue(wrapper.contains("echo \"EK99235_RESULT=OK ok=1 uid=0 enforce=1 registered=verified loader=\$LOADER mgr=\$MGR harness_rc=\$HRC\""))
        assertTrue(wrapper.contains("echo \"EK99235_RESULT=FAIL ok=0 why=strong_evidence_missing root=\$_root finalize=\$_fin module=\$_mod harness_rc=\$HRC\""))
        assertFalse(wrapper.contains("uid=0 euid=0 (fake cred active)"))
        assertFalse(wrapper.contains("cmd status=Ok"))
        assertFalse(wrapper.contains("mgr_registered"))
        assertTrue("管理器的包名只作为参数传入收尾", wrapper.contains("export EXTRACTKIT_MGR=\"\${EK99235_MGR:-com.sukisu.ultra}\""))
        // 展示层解析器仍须拒绝 root=0 的自报，不得把 mgr_loaded 当注册。
        val layers = ChainVerdict.parse("OK mgr_loaded=1 root=0 mgr=unverified reg= via=ksu_stage")
        assertFalse(layers.root)
    }

    @Test fun tracefsVerdictComesFromTheObservedStreamNotASecondDeadBinder() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        assertTrue(source.contains("markers = listOf(\"[+] ksu ready\")"))
        // 只认 stream 的最终成功：marker 命中即可，驻留与尾部失败串不再否决成功。
        assertTrue(source.contains("val late = res.ok && res.marker == \"[+] ksu ready\""))
        assertFalse(source.contains("!res.timedOut && !res.parked"))
        assertFalse(source.contains("[+] ksu ready' \" + runLog"))
        assertFalse(source.contains("val lateLines = one("))
        assertTrue(source.contains("streamOutcomeOk(marker, clean, failed, fatal, parked)"))
    }

    @Test fun tracefsChainFailMarkersExistInThePinnedPayload() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val bin = bytes("assets/payload/ek99491tracefs/ek99491tracefs-6.6").toString(Charsets.ISO_8859_1)
        val line = source.lineSequence().first { it.contains("failMarkers = listOf(") && it.contains("[-] ksu:") }
        for (m in listOf("PARKED", "[-] oracle miss", "[-] ksu: ", "real_cred did not take the forged cred", "already ran a fire run")) {
            assertTrue("payload lacks $m", bin.contains(m))
            assertTrue("failMarkers lacks $m", line.contains("\"$m\""))
        }
        // 旧标记在 wacom 载荷里根本不存在，等于从未起作用。
        assertFalse(line.contains("[-] forged cred"))
        assertFalse(line.contains("[-] selinux"))
    }

    @Test fun tracefsPayloadNeverAbortsOnRemovedInlineSymsCheck() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        // 9.731 起 ksu 参数必须能进入提权：统一 finalizer 接管前，载荷旧 ko_syms_check
        // 占位恒失败；载荷中不得再有该调用或旧报错文案。
        val exp = File("../payload/src/ek99491/exp.c").readText()
        val handoff = File("../payload/src/ek99491/handoff.c").readText()
        assertFalse("载荷恢复了启动即退的旧预检调用", exp.contains("ko_syms_check("))
        assertFalse("远端仍输出旧 ko-syms precheck 报错", exp.contains("ko-syms precheck"))
        assertFalse("handoff 仍保留恒失败的旧预检占位", handoff.contains("ko symbol check moved to ek-loader"))
        // 管道必须开启 pipefail，真实非零退出码才能进入 stream 的 reason 诊断。
        val chain = source.lineSequence().first { it.contains("val chainCmd =") && it.contains("set -o pipefail") }
        assertTrue("99491 管道未开启 pipefail", chain.contains("set -o pipefail; cd /data/local/tmp && env "))
        assertTrue("finalizer 标记判定丢失", source.contains("""val finSeen = one("grep -cxF " + Ek53361.shSingleQuote(finLine)"""))
    }

    @Test fun wacomManagerCliIsResolvedPerRunAndShellQuoted() {
        val source = text("kotlin/com/extractkit/app/ExtractEngine.kt")
        val patch = source.substringAfter("private fun patchProfileText").substringBefore("private fun deployProfile")
        assertTrue(patch.contains("mgrCliPath = null"))
        assertFalse(patch.contains("if (mgrCliPath == null)"))
        assertTrue(patch.contains("SAFE_LIB_NAME.matches(name)"))
        assertTrue(source.contains("if (!SAFE_LIB_NAME.matches(so))"))
        assertTrue(source.contains("val qCli = Ek53361.shSingleQuote(cliPath)"))
        // 9.7xx: 工作区门从「ls -ld / rm -rf / mkdir / 再看一次」五次往返收成一条幂等命令。
        assertTrue(source.contains("val dirProbe = one("))
        assertTrue(source.contains("chain workdir and fallback are both unavailable"))
        // 9.7xx: staging 从「命令链里 ls 一次 + 事后另发 ls -l 一次」改成 STAGED_OK 哨兵并可硬早退。
        assertTrue(source.contains("&& echo STAGED_OK || echo STAGED_FAIL"))
        assertTrue(source.contains("\"WACOM_STAGE\""))
    }

    @Test fun ek53361ReaderErrorCannotCountAsCleanEof() {
        val source = text("kotlin/com/extractkit/app/Ek53361.kt")
        assertTrue(source.contains("readError.set(t.toString())"))
        assertTrue(source.contains("val cleanEof = eof && readError.get() == null"))
        assertTrue(source.contains("if (cleanEof) cleanupQuietly { session.close() } else cleanupQuietly { session.terminate() }"))
        assertTrue(source.contains("val ok = layers.ok"))
        assertFalse(source.contains("val ok = layers.root"))
    }
}
