package com.extractkit.app

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 共用符号表的契约：payload/ksyms 是唯一来源，任何链都得能推、能引用。
 */
class EkKsymsSharedTest {

    private fun assetsRoot(): File =
        listOf("src/main/assets", "app/src/main/assets")
            .map { File(it) }
            .firstOrNull { it.isDirectory }
            ?: error("找不到 assets 目录（cwd=${File(".").absolutePath}）")

    private fun asset(rel: String): String = File(assetsRoot(), rel).readText()

    private fun source(name: String): String =
        listOf("src/main/kotlin/com/extractkit/app/$name", "app/src/main/kotlin/com/extractkit/app/$name")
            .map { File(it) }.first { it.isFile }.readText()

    @Test
    fun theSharedDirectoryIsTheOnlyTableSource() {
        val dir = File(assetsRoot(), EkKsyms.ASSET_DIR)
        val files = dir.listFiles { f -> f.name.endsWith(".ksyms") }.orEmpty()
        assertEquals(28, files.size)
        for (f in files) {
            assertTrue(f.name, f.name.matches(Regex("ek-g[0-9a-f]{12}[.]ksyms")))
            assertTrue(f.name, f.length() > 4_000)
        }
        assertEquals("ek-g17aaa32c57d4.ksyms", EkKsyms.fileName("g17aaa32c57d4"))
        assertEquals("payload/ksyms/ek-g17aaa32c57d4.ksyms", EkKsyms.assetPath("g17aaa32c57d4"))
        assertNull(EkKsyms.assetPath(" "))
        assertFalse(File(assetsRoot(), "payload/ek53361/ksyms").exists())
        assertTrue(asset("SHA256SUMS.txt").contains("payload/ksyms/ek-g17aaa32c57d4.ksyms"))
    }

    @Test
    fun allFourChainsResolveThroughTheSharedEntryPoint() {
        for (name in listOf("Ek53361.kt", "Ek99235.kt", "Ek143204.kt", "ExtractEngine.kt")) {
            val src = source(name)
            assertTrue(name, src.contains("EkKsyms."))
            assertFalse(name, src.contains("payload/ek53361/ksyms"))
        }
    }

    @Test
    fun kopatchCarriesTableAndSlideIntoFinalize() {
        val chain99235 = asset("payload/ek99235/ek99235_chain.sh")
        assertTrue(chain99235.contains("EXTRACTKIT_SLIDE"))
        val post143204 = asset("payload/ek143204/ek143204_post.sh")
        assertTrue(post143204.contains("EXTRACTKIT_SYMS"))
        assertTrue(post143204.contains("EXTRACTKIT_SLIDE"))
        assertTrue(post143204.contains("slide *= *0x[0-9a-f]*"))
        val run143204 = asset("payload/ek143204/ek143204_run.sh")
        assertTrue(run143204.contains("EXTRACTKIT_SYMS"))
        assertTrue(run143204.contains("export EXTRACTKIT_MGR"))
        val fin = asset("stage/ek_finalize.sh")
        assertTrue(fin.contains("fail no_syms 12"))
        assertTrue(fin.contains("fail no_slide 13"))
        assertTrue(fin.contains("--syms"))
        assertTrue(fin.contains("--slide"))
        assertTrue(fin.contains("EXTRACTKIT_SLIDE_LOG"))
        assertTrue(fin.contains("slide *= *0x[0-9a-f]*"))
        val engine = source("ExtractEngine.kt")
        assertTrue(engine.contains("EkKsyms.resolve(ctx, env.kernel"))
        assertTrue(engine.contains("EXTRACTKIT_SYMS="))
        assertTrue(engine.contains("EXTRACTKIT_SLIDE_LOG="))
    }
}
