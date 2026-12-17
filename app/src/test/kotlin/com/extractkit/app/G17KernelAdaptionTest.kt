package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * 9.587: boot_v970887.img = 6.1.157-android14-11-g17aaa32c57d4。
 * 五处链路表必须都认得这颗内核，且 pin 的字节真实落盘、sha 对齐；
 * 否则真机上会走到『表里有、资源缺』的坑。
 */
class G17KernelAdaptionTest {

    private val rel = "6.1.157-android14-11-g17aaa32c57d4"
    private val assets = File("src/main/assets")

    private fun sha256(b: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(b)
        val sb = StringBuilder(d.size * 2)
        for (x in d) sb.append(String.format("%02x", x.toInt() and 0xff))
        return sb.toString()
    }

    private fun assertAsset(relPath: String, size: Int, sha: String) {
        val f = File(assets, relPath)
        assertTrue("missing asset: " + relPath, f.isFile)
        val b = f.readBytes()
        assertEquals("size of " + relPath, size, b.size)
        assertEquals("sha256 of " + relPath, sha.lowercase(), sha256(b).lowercase())
    }

    @Test
    fun allChainTablesResolveG17AndAssetsAreReal() {
        assumeTrue("assets 不在预期位置: " + assets.absolutePath, assets.isDirectory)

        // 99235
        val e99235 = Ek99235Table.forKernel(rel)
        assertNotNull("Ek99235Table 不认 g17", e99235)
        assertEquals("g17aaa32c57d4", e99235!!.token)
        // 9.653: seven links plus the complete layout consumed by the parameterized engine.
        assertAsset(Ek99235Table.assetPath(e99235), 1425, "a076828785e0066d7d1158fa4f12792c95eed9ea4197e26de4877372aaadd07f")

        // 53361（含 kaslr 表依赖的 ksyms）
        val e53361 = Ek53361Table.forKernel(rel)
        assertNotNull("Ek53361Table 不认 g17", e53361)
        assertEquals("g17aaa32c57d4", e53361!!.token)
        assertAsset(Ek53361Table.assetPath(e53361), 693, "5bdddb9bf0eee1f5c196e94721a3807adeb0b55abe4376d7dea2a0bb9329f3aa")
        assertAsset("payload/ek53361/ksyms/ek53361-g17aaa32c57d4.ksyms", 9061, "f13e206b7ff9c7ed22379ed8afd96136399fa9b13638e12143b97d7331501648")

        // 9.624: raw tracefs is fail-closed; historical assets stay for audit but never match.
        assertNull(Ek99491TracefsRaw.forKernel(rel))
        assertFalse(Ek99491TracefsRaw.supports(rel))
        assertAsset("payload/ek99491tracefsraw/ko/ek99491_kernel.ko", 484200, "47bca54a1312e160545e526aad6a76fe0f8e6748cc155cbdcae0344a22d4c10d")
        assertAsset("payload/ek99491tracefsraw/syms/ek99491_syms-" + rel + ".txt", 8410, "e1af31acf8ac3ea02b2af996bbc0e7f299ac88052b676a9f06cbf8697a5e280d")
        assertAsset("payload/ek99491tracefsraw/ek_patch", 896000, "a29ee73b715fc229cba522f38032bd622a81e7d8f9534a094ab72595fa48ddfd")

        // 99491 tracefs 非 raw 符号表
        val syms = ExtractEngine.SYMS_BY_RELEASE[rel]
        assertNotNull("SYMS_BY_RELEASE 不认 g17", syms)
        assertAsset(syms!!.first, syms.second, syms.third)

        // Wacom / EK-W1 profile
        val w = WacomBuiltin.forKernel(rel)
        assertNotNull("WacomBuiltin 不认 g17", w)
        assertAsset(w!!.asset, w.size, w.sha256)
    }
}
