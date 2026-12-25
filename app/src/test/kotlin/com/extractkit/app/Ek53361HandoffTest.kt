package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Ek53361HandoffTest {
    private fun asset(rel: String): String =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel").map { File(it) }
            .firstOrNull { it.isFile }?.readText() ?: error("missing assets/$rel")

    @Test fun postIsThinHandoffWithoutLoaderOrRegistrationLogic() {
        val post = asset("payload/ek53361/ek53361_post.sh")
        for (forbidden in listOf("extractko", "ksu_late_load", "late-load", "patch --no-enforce", "setenforce", "/proc/modules", "REG_ONLY=1", "MGR_STATE")) {
            assertFalse("thin post must not contain loader logic: $forbidden", post.contains(forbidden))
        }
        assertTrue(post.contains("case \"\$_e\" in 0|1) ;; *) _e=unknown ;; esac"))
        assertTrue(post.contains("if [ \"\$_u\" != \"0\" ] || [ \"\$_e\" = \"unknown\" ]"))
        assertTrue(post.indexOf("EK53361_ROOT_VERIFY uid=0 euid=0 enforce=\$_e") < post.indexOf("sh \"\$FINAL\""))
        for (required in listOf(
            "export EXTRACTKIT_LOADER=\"\$LOADER\"", "EXTRACTKIT_MGR=\"\$MGR\"",
            "EXTRACTKIT_STAGE=\"\$STAGE\"", "EXTRACTKIT_KO_NAME=\"\$KON\"",
            "EXTRACTKIT_SLIDE=\"\$SLIDE\"", "EXTRACTKIT_SLIDE_LOG=\"\$D/post.log\"",
            "unset EXTRACTKIT_REGISTER_ONLY EXTRACTKIT_ENFORCE_PATH EXTRACTKIT_PROBE_ONLY EXTRACTKIT_DRYRUN REGISTER_ONLY ENFORCE_PATH PROBE_ONLY DRYRUN",
            "EK53361_HANDOFF=FAIL", "sh \"\$FINAL\"", "EK53361_FINALIZE_RC=\$rc",
        )) assertTrue("thin post missing contract: $required", post.contains(required))
    }

    @Test fun renderPostEmitsOnlyHandoffLiterals() {
        val tpl = asset("payload/ek53361/ek53361_post.sh")
        val late = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.6", loaderMode = "lateload")
        assertTrue(late.contains("MGR='com.sukisu.ultra'"))
        assertTrue(late.contains("LOADER='lateload'"))
        for (raw in listOf("__MGR__", "__LOADER_MODE__", "__LOADER_SHA__")) assertFalse(late.contains(raw))
        val patch = Ek53361.renderPost(tpl, "me.weishu.kernelsu", "", "6.6", loaderMode = "kopatch")
        assertTrue(patch.contains("LOADER='kopatch'"))
        assertTrue(patch.contains("MGR='me.weishu.kernelsu'"))
        assertEquals(1, late.split("sh \"\$FINAL\"").size - 1)
    }

    @Test fun chainCertifiesOnlyRootAndExactUnifiedFinalizerEvidence() {
        val chain = asset("payload/ek53361/ek53361_chain.sh")
        for (forbidden in listOf("/proc/modules", "module_live", "MGR_STATE", "EK53361_KSU_RESULT=OK", "what=root_caps+ksu")) {
            assertFalse("chain must not use weak/old success: $forbidden", chain.contains(forbidden))
        }
        assertTrue(chain.contains("LOADER=\${EK53361_LOADER:-lateload}"))
        assertTrue(chain.contains("echo \"EK53361_RESULT=R9 ok=0 why=bad_loader\""))
        assertTrue(chain.contains("grep -qE '^EK53361_ROOT_VERIFY uid=0 euid=0 enforce=[01]$' \"\$PL\""))
        assertTrue(chain.contains("FIN_COUNT=\$(grep -c '^EK_FINALIZE=' \"\$PL\""))
        assertTrue(chain.contains("if [ \"\$FIN_COUNT\" = \"1\" ] && grep -qxF \"EK_FINALIZE=OK mode=\$LOADER mgr=\$MGR enforce=1 registered=verified\" \"\$PL\""))
        assertTrue(chain.contains("if [ \"\$ROOT_OK\" = 1 ] && [ \"\$FIN_OK\" = 1 ] && [ \"\$ENF_AFTER\" = 1 ]; then"))
        assertTrue(chain.contains("what=root_caps+manager_registration"))
        assertTrue(chain.contains("why=finalize_failed_or_unverified"))
        assertFalse(chain.contains("ENF_AFTER=1\n"))
    }

    @Test fun runnerPassesSelectedLoaderAndRejectsUnknown() {
        val src = listOf("src/main/kotlin/com/extractkit/app/Ek53361.kt", "app/src/main/kotlin/com/extractkit/app/Ek53361.kt")
            .map { File(it) }.firstOrNull { it.isFile }?.readText() ?: error("Ek53361.kt missing")
        assertTrue(src.contains("if (loaderMode != \"kopatch\" && loaderMode != \"lateload\")"))
        assertTrue(src.contains("EK53361_BAD_LOADER"))
        assertTrue(src.contains("\" EK53361_LOADER=\" + shellWord(loaderMode)"))
        assertTrue(src.contains("loaderMode,"))
    }
}
