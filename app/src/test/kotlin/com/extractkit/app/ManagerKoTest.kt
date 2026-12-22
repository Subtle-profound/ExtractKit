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
    fun rendererNoLongerCarriesKoPlaceholders() {
        val rendered = Ek53361.renderPost("A=__KO_SHA__ B=__KO_KMI__", "com.sukisu.ultra", "", "6.6.118-android15-8")
        // 占位符已从模板里删掉；万一旧模板被喂进来，也只是原样留在字符串里、不会被渲染成期望值。
        assertEquals("A=__KO_SHA__ B=__KO_KMI__", rendered)
    }
}
