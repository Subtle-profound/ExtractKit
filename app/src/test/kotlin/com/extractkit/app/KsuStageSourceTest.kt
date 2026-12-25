package com.extractkit.app

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Shared ksud registration stage contract (rewritten in 9.733).
 *
 * The stage may only resolve the selected package's own ksud and produce a strict
 * appid proof. SELinux restore belongs to ek_finalize.sh; unrelated system and
 * /data/adb mutations, writable hints, module-only success and module fallbacks
 * must not return.
 */
class KsuStageSourceTest {
    private fun script(): String =
        listOf("src/main/assets/stage/ksu_stage.sh", "app/src/main/assets/stage/ksu_stage.sh")
            .map { File(it) }.firstOrNull { it.isFile }?.readText()
            ?: error("missing stage/ksu_stage.sh")

    @Test fun resolvesOnlySelectedPackageLibraries() {
        val sh = script()
        assertTrue(sh.contains("EXTRACTKIT_MGR"))
        assertTrue(sh.contains("/lib/\$_abi"))
        assertTrue(sh.contains("arm64-v8a"))
        assertTrue(sh.contains("ksud_like()"))
        assertTrue(sh.contains("--version"))
        assertTrue(sh.contains("[resolve] cli_ok=1 source=exec"))
        assertTrue(sh.contains("hints are deliberately ignored"))
        assertFalse(sh.contains("EXTRACTKIT_KSUD_PATH"))
        assertFalse(sh.contains("ksu.cli"))
    }

    @Test fun strictAppidProofAndSingleMachineReadableLine() {
        val sh = script()
        assertTrue(sh.contains("appid_confirmed()"))
        assertTrue(sh.contains("kernel_appid_confirmed()"))
        assertTrue(sh.contains("set manager appid"))
        assertTrue(sh.contains("EK_STAGE_REGISTERED mgr=\$MGR appid=\$1 evidence=\$2"))
        assertTrue(sh.contains("ksud_appid|kernel_param"))
        assertTrue(sh.contains("module_live alone is never success"))
        assertFalse(sh.contains("evidence=module"))
    }

    @Test fun stageNeverRestoresOrBreaksEnforce() {
        val sh = script()
        assertFalse(sh.contains("/sys/fs/selinux/enforce"))
        assertFalse(sh.contains("setenforce"))
        assertTrue(sh.contains("enforce untouched here; ek_finalize.sh restores and verifies it"))
        assertTrue(sh.contains("SELinux enforce"))
    }

    @Test fun unrelatedSideEffectsAndModuleFallbackAreGone() {
        val sh = script()
        for (bad in listOf("pstore", "sig_enforce", "panic_on_oops", "panic_on_warn",
            "safe_mode", "repair_adb_tree", "ksu_relabel", "insmod", "static_pick_ko",
            "root_uid", "ksu_params", "mgr_registered", "candidates.all")) {
            assertFalse("stage still contains \$bad", sh.contains(bad))
        }
    }

    @Test fun diagnosticModesDoNotWriteOrRegister() {
        val sh = script()
        assertTrue(sh.contains("EXTRACTKIT_DRYRUN"))
        assertTrue(sh.contains("EXTRACTKIT_PROBE_ONLY"))
        assertTrue(sh.contains("dryrun=1 nothing written"))
        assertTrue(sh.contains("probe-only: nothing registered; /data/adb untouched"))
        assertTrue(sh.contains("case \"\$DRYRUN:\$PROBE_ONLY\" in 0:0) WRITE=1;; esac"))
    }

    @Test fun boundedExecAndCopiesUsePrivateRootWorkdir() {
        val sh = script()
        assertTrue(sh.contains("command -v timeout"))
        assertTrue(sh.contains("mktemp -d /data/local/tmp/extractkit-stage.XXXXXX"))
        assertTrue(sh.contains("chmod 700 \"\$WORK\""))
        assertTrue(sh.contains("od -An -N8 -tx1 /dev/urandom"))
        assertTrue(sh.contains("(umask 077; mkdir \"\$WORK\")"))
        assertTrue(sh.contains("cannot secure private work dir"))
        assertTrue(sh.contains("echo \"[ksu] cannot create private work dir: \$WORK\" >&2"))
        assertTrue(sh.contains("grep '^Cap' /proc/self/status >&2"))
        assertTrue(sh.contains("WORK=$(mktemp -d /data/local/tmp/extractkit-stage.XXXXXX 2>/dev/null) || WORK=\"\""))
        assertTrue(sh.contains("trap cleanup EXIT"))
        assertTrue(sh.contains("rm -rf \"\$WORK\""))
        assertTrue(sh.contains("return 125"))
    }

    @Test fun registerOnlyRefusesToLoadAnAbsentModule() {
        val sh = script()
        assertTrue(sh.contains("if [ \"\$REGISTER_ONLY\" = 1 ] && ! module_live"))
        assertTrue(sh.contains("refusing to load a module from this stage"))
        assertTrue(sh.contains("unloading once via the same ksud"))
        assertTrue(sh.contains("^\$KON "))
    }
}
