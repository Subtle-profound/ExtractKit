package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.680（用户 m08908）：53361 的 ko 回到「从已装管理器 .so 里抽」，apk 不再随包任何 .ko。
 * 这里钉四件事：1) assets 里确实一颗 ko 都没有；2) post.sh 只有 extract_mgr_ko 一条来源，
 * 无 apk 分支、无 __KO_* 占位符、无自打 ko 的早退；3) KMI 与抽取失败两条失败口径仍在；
 * 4) chain.sh 把 ko_missing / ko_kmi_mismatch 仍映射成 R10（不再落成笼统的 ksud_not_loaded）。
 */
class ManagerKoTest {

    private fun asset(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel")
            .map { File(it) }.firstOrNull { it.isFile }
            ?: error("找不到 assets/$rel，cwd=" + File(".").absolutePath)

    private fun script(rel: String): String = asset(rel).readText()

    @Test
    fun noBundledKoInAssets() {
        val dir = listOf("src/main/assets/payload/ek53361/lkm", "app/src/main/assets/payload/ek53361/lkm")
            .map { File(it) }.firstOrNull { it.isDirectory }
        assertTrue("9.680 起 lkm/ 目录必须不存在：" + dir, dir == null)
        // 兜底：任何 300 KB 以上的 .ko 都不该再随包（2,856,016 B 六颗已删）。
        val bigKo = listOf("src/main/assets", "app/src/main/assets")
            .map { File(it) }.first { it.isDirectory }
            .walkTopDown().filter { it.isFile && it.name.endsWith(".ko") && it.length() > 300_000 }
            .toList()
        assertTrue("apk 里还有大 ko：" + bigKo, bigKo.isEmpty())
    }

    @Test
    fun postHasSingleManagerExtractionPath() {
        val sh = script("payload/ek53361/ek53361_post.sh")
        assertTrue("没有管理器抽取标记", sh.contains("EK53361_KO_MGR="))
        assertTrue("没有 extractko 调用", sh.contains("\"\$ENGINE\" extractko \"\$BEST\""))
        assertTrue("KMI 不符必须显式拒绝", sh.contains("EK53361_KO_MGR_REJECT=1"))
        assertTrue("KMI 不符的失败口径丢了", sh.contains("FAIL_WHY=ko_kmi_mismatch"))
        assertTrue("抽不到的失败口径丢了", sh.contains("FAIL_WHY=ko_missing"))
        assertFalse("apk 分支必须删掉", sh.contains("KO_SRC=apk"))
        assertFalse("自打 ko 早退必须删掉", sh.contains("EK53361_KO_LKM_REJECT=1"))
        assertFalse("占位符残留", sh.contains("__KO_SHA__") || sh.contains("__KO_KMI__"))
        assertFalse("回落到旧 ko 的标记残留", sh.contains("EK53361_KO_FALLBACK=manager"))
        // 抽取是唯一来源：出现次数必须是 1（函数体内那一次调用）。
        val call = "CAND=\$(extract_mgr_ko"
        assertEquals("extract_mgr_ko 调用点应只有一处", 1, sh.split(call).size - 1)
    }

    @Test
    fun chainStillReportsKoFailuresAsR10() {
        val sh = script("payload/ek53361/ek53361_chain.sh")
        assertTrue(sh.contains("EK53361_RESULT=R10 ok=0 why=ko_missing"))
        assertTrue(sh.contains("EK53361_KO_VERDICT=ko_missing"))
        assertTrue(sh.contains("EK53361_RESULT=R10 ok=0 why=ko_kmi_mismatch"))
        assertTrue(sh.contains("EK53361_KO_VERDICT=ko_kmi_mismatch"))
        // 文案不能再指向「随包 6 颗」—— 那是 9.676~9.679 的形态。
        assertFalse("chain 文案还在讲随包 lkm", sh.contains("随包 6 颗 lkm"))
    }

    @Test
    fun rendererNoLongerCarriesKoPlaceholders() {
        val rendered = Ek53361.renderPost("A=__KO_SHA__ B=__KO_KMI__", "com.sukisu.ultra", "", "6.6.118-android15-8")
        // 占位符已从模板里删掉；万一旧模板被喂进来，也只是原样留在字符串里、不会被渲染成期望值。
        assertEquals("A=__KO_SHA__ B=__KO_KMI__", rendered)
    }
}
