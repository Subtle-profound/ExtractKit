package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.676（用户 m07797）：53361 改用用户自打的六颗 lkm，不再从管理器 .so 里抽。
 * 这里钉三件事：1) KMI 选包规则（5.15 要靠 androidN 分开 android13/android14）；
 * 2) 选中后确实把字节钉与 KMI 标签渲染进 post.sh；3) 六颗确实在 assets 里、脚本确实优先用它。
 */
class LkmKoTest {

    private fun asset(rel: String): File =
        listOf("src/main/assets/$rel", "app/src/main/assets/$rel")
            .map { File(it) }.firstOrNull { it.isFile }
            ?: error("找不到 assets/$rel，cwd=" + File(".").absolutePath)

    @Test
    fun picksKoByKmiAndAndroidRelease() {
        assertEquals("payload/ek53361/lkm/kernelsu-android14-6.1.ko", Ek53361.lkmAssetFor("6.1.166-android14-11-g0b6f0c9d4e3c", 34))
        assertEquals("payload/ek53361/lkm/kernelsu-android15-6.6.ko", Ek53361.lkmAssetFor("6.6.127-android15-8-g46a034eca005-4k", 35))
        assertEquals("payload/ek53361/lkm/kernelsu-android16-6.12.ko", Ek53361.lkmAssetFor("6.12.76-android16-6-g142ddad31e60-4k", 36))
        assertEquals("payload/ek53361/lkm/kernelsu-android17-6.18.ko", Ek53361.lkmAssetFor("6.18.32-android17-4k-g47cc22554442", 36))
        // 5.15 有两颗，必须靠 androidN 分开 —— 只按主.次 会选错。
        assertEquals("payload/ek53361/lkm/kernelsu-android13-5.15.ko", Ek53361.lkmAssetFor("5.15.202-android13-5.15.202_r00", 33))
        assertEquals("payload/ek53361/lkm/kernelsu-android14-5.15.ko", Ek53361.lkmAssetFor("5.15.202-android14-9-g0d1c2b3a4f5e", 34))
        // release 里没有 androidN 段时用 SDK 推；5.15 靠 SDK 也能分开。
        assertEquals("payload/ek53361/lkm/kernelsu-android14-5.15.ko", Ek53361.lkmAssetFor("5.15.202-dirty", 34))
        assertEquals("payload/ek53361/lkm/kernelsu-android13-5.15.ko", Ek53361.lkmAssetFor("5.15.202-dirty", 33))
        // 主.次 只对应一颗时，不知道 androidN 也能命中。
        assertEquals("payload/ek53361/lkm/kernelsu-android14-6.1.ko", Ek53361.lkmAssetFor("6.1.166-dirty", 99))
        // 没覆盖的 KMI 一律不选，交给 post.sh 回落管理器 so。
        assertNull(Ek53361.lkmAssetFor("5.10.209-android12-9", 32))
        assertNull(Ek53361.lkmAssetFor("4.19.157-android11", 30))
        assertNull(Ek53361.lkmAssetFor("", 34))
    }

    @Test
    fun kmiLabelIsReadable() {
        assertEquals("android14-6.1", Ek53361.lkmKmiOf("payload/ek53361/lkm/kernelsu-android14-6.1.ko"))
        assertEquals("android16-6.12", Ek53361.lkmKmiOf("payload/ek53361/lkm/kernelsu-android16-6.12.ko"))
    }

    @Test
    fun renderWritesKoPinAndKmiButNeverInjects() {
        val tpl = "KO_SHA=__KO_SHA__\nKO_WANT='__KO_KMI__'\n"
        val hex = "b".repeat(64)
        val good = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.1.166-android14", koSha = hex, koKmi = "android14-6.1")
        assertTrue("ko 的 sha256 没被写入", good.contains("KO_SHA=$hex"))
        assertTrue("KMI 标签没被写入", good.contains("KO_WANT='android14-6.1'"))
        val junk = Ek53361.renderPost(tpl, "com.sukisu.ultra", "", "6.1.166-android14", koSha = "KO_NOT_HEX", koKmi = "a'; rm -rf /;\n")
        assertFalse("非 hex 必须被丢弃", junk.contains("KO_NOT_HEX"))
        assertFalse("KMI 里的引号/分号/换行必须被剔除", junk.contains("rm -rf") || junk.contains("';"))
        assertFalse("占位符必须被清空", junk.contains("__KO_SHA__") || junk.contains("__KO_KMI__"))
    }

    @Test
    fun sixBundledKoExistWithKernelsuName() {
        // 用户 m07797 发来的六颗，name 字段都是 kernelsu；这里只核「在不在、是不是 ELF aarch64」。
        val want = listOf("android13-5.15", "android14-5.15", "android14-6.1", "android15-6.6", "android16-6.12", "android17-6.18")
        var total = 0L
        for (k in want) {
            val f = asset("payload/ek53361/lkm/kernelsu-$k.ko")
            val b = f.readBytes()
            total += b.size
            assertEquals("不是 ELF", 0x7f, b[0].toInt() and 0xff)
            assertEquals("不是 ELF", 'E'.code, b[1].toInt() and 0xff)
            assertEquals("不是 aarch64", 0xb7, b[18].toInt() and 0xff)
            assertEquals("不是 aarch64", 0x00, b[19].toInt() and 0xff)
            assertTrue("$k 太小，不像 ko", b.size > 300_000)
        }
        assertEquals("六颗合计字节数变了，说明混进了别的文件", 2_856_016L, total)
        // 资产名必须和 lkmAssetFor 返回的路径完全一致，否则选了也读不到。
        assertEquals("payload/ek53361/lkm/kernelsu-android14-6.1.ko", Ek53361.lkmAssetFor("6.1.166-android14-11", 34))
        assertTrue(asset(Ek53361.lkmAssetFor("6.1.166-android14-11", 34)!!).isFile)
    }

    @Test
    fun postPrefersBundledKoAndOnlyFallsBackWhenMissing() {
        val sh = asset("payload/ek53361/ek53361_post.sh").readText()
        assertTrue("没有钉 ko 字节", sh.contains("pin \"__KO_SHA__\" \"\$D/kernelsu.ko\" ko"))
        assertTrue("没有优先用 App 推来的 ko", sh.contains("KO_SRC=apk"))
        assertTrue("没有 KMI 自检", sh.contains("EK53361_KO_LKM_REJECT=1"))
        assertTrue("主.次 不符没有失败退出", sh.contains("FAIL_WHY=ko_kmi_mismatch"))
        assertTrue("没有回落标记", sh.contains("EK53361_KO_FALLBACK=manager"))
        // 抽取管理器 so 的动作必须排在自打 ko 判定之后（回落分支里）。
        val lkmCheck = sh.indexOf("EK53361_KO_LKM_REJECT=1")
        val fallback = sh.indexOf("if [ -z \"\$KO\" ]; then")
        // 只比调用点：extract_mgr_ko() 的函数体在文件更上面，定义位置没有意义。
        val extract = sh.indexOf("CAND=$(extract_mgr_ko | tail")
        assertTrue("找不到自打 ko 判定", lkmCheck > 0)
        assertTrue("找不到回落分支", fallback > 0)
        assertTrue("找不到 extractko 调用点", extract > 0)
        assertTrue("回落分支没有包住 extractko", lkmCheck < fallback && fallback < extract)
    }

    @Test
    fun chainReportsKoKmiMismatchAsR10() {
        val sh = asset("payload/ek53361/ek53361_chain.sh").readText()
        assertTrue("没有 ko_kmi_mismatch 的结论", sh.contains("EK53361_RESULT=R10 ok=0 why=ko_kmi_mismatch"))
        assertTrue("没有 KO_VERDICT", sh.contains("EK53361_KO_VERDICT=ko_kmi_mismatch"))
    }
}
