package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 9.460: 53361 的内置表按 build token 精确匹配，表外内核必须拒跑。
 */
class Ek53361TableTest {

    @Test
    fun matchesOurHonorBuild() {
        val e = Ek53361Table.forKernel("6.6.118-android15-8-g554929766a0d-abogki544555896-4k")
        assertEquals("g554929766a0d", e?.token)
        assertEquals("payload/ek53361/profiles/ek53361-g554929766a0d.profile", Ek53361Table.assetPath(e!!))
    }

    @Test
    fun inTableKernelsHitAndOutsideStillRejects() {
        // 9.507: 表里已有 7 条（含 6.1 的 g19a4 / g8ad5，都是离线标定、bindko 261/261 核过）；
        // 9.652 起 g142dd 已按自身 kallsyms/BTF 收录；表外构建仍必须返回 null。
        assertEquals("g19a495a97bff",
            Ek53361Table.forKernel("6.1.157-android14-11-g19a495a97bff-abogki565032418-4k")?.token)
        assertEquals("g8ad5c88ab453",
            Ek53361Table.forKernel("6.1.157-android14-11-g8ad5c88ab453-ab12345678")?.token)
        val g142 = Ek53361Table.forKernel("6.12.58-android16-6-g142ddad31e60-abogki576095858-4k")
        assertEquals("g142ddad31e60", g142?.token)
        assertEquals("payload/ek53361/profiles/ek53361-g142ddad31e60.profile", Ek53361Table.assetPath(g142!!))
        assertTrue(!g142.tested && g142.bindMiss == null)
        assertNull(Ek53361Table.forKernel("6.1.157-android14-11-g000000000000-abogki565032418-4k"))
    }

    @Test
    fun noTokenKernelFallsBackToRelease() {
        // 9.534：boot (8).img 的 release 里没有 g<12hex>，只能按 release 全串回落。
        assertEquals("g3cb4124251e1",
            Ek53361Table.forKernel("6.1.157-android14-11-maybe-dirty")?.token)
        // 差一个字符就不是同一颗，必须仍然 null。
        assertNull(Ek53361Table.forKernel("6.1.157-android14-11-maybe-dirtx"))
        assertNull(Ek53361Table.forKernel("6.1.157-android14-11"))
    }

    @Test
    fun unknownKernelIsNull() {
        assertNull(Ek53361Table.forKernel("6.12.81-android17-6-g52d15c39d3a7-abogki600000000-4k"))
        assertNull(Ek53361Table.forKernel(""))
        assertNull(Ek53361Table.forKernel(null))
    }

    @Test
    fun everyEntryIsUniqueAndWellFormed() {
        // 9.507：1 -> 7（本机实测 1 条 + 离线标定 5 条 + 9.507 新收的 g8ad5c88ab453）
        // 9.509：+2（g12ec16899c1d / gaaa383620ebf）→ 9；9.513：+1（g160d27909d27）→ 10
        // 9.530：+1（g3306a328b7be，boot (7).img）→ 15
        // 9.534：+1（g3cb4124251e1，boot (8).img，release 无 build token）→ 16
        // 9.587：+1（g17aaa32c57d4）→ 18；5.15 两条 → 20；9.652 g142ddad31e60 → 21。
        assertEquals(21, Ek53361Table.ENTRIES.size)
        assertEquals(Ek53361Table.ENTRIES.size, Ek53361Table.ENTRIES.map { it.token }.toSet().size)
        assertEquals(Ek53361Table.ENTRIES.size, Ek53361Table.ENTRIES.map { it.file }.toSet().size)
        Ek53361Table.ENTRIES.forEach { e ->
            assertTrue(e.token.matches(Regex("g[0-9a-f]{12}")))
            assertTrue(e.file.endsWith(".profile"))
            // 9.534：自编内核（banner 无 g<hash>）的 token 是自拟的，不再要求出现在 release 里；
            // 但只要 release 里带 g<hash> 段，就必须与 token 一致。
            Ek53361Table.tokenOf(e.release)?.let { assertEquals(it, e.token) }
        }
    }
}
