package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Ek99235TableTest {

    @Test
    fun matchesKnownBuilds() {
        val e = Ek99235Table.forKernel("6.6.139-android15-8-g160d27909d27-abogki586174352-4k")
        assertEquals("g160d27909d27", e?.token)
        assertEquals("payload/ek99235/profiles/ek99235-g160d27909d27.profile", Ek99235Table.assetPath(e!!))
        assertEquals("g554929766a0d",
            Ek99235Table.forKernel("6.6.118-android15-8-g554929766a0d-abogki544555896-4k")?.token)
    }

    @Test
    fun outsideTableRejects() {
        val g142 = Ek99235Table.forKernel("6.12.58-android16-6-g142ddad31e60-abogki576095858-4k")
        assertEquals("g142ddad31e60", g142?.token)
        assertEquals("payload/ek99235/profiles/ek99235-g142ddad31e60.profile", Ek99235Table.assetPath(g142!!))
        assertEquals(Ek99235Table.Support.VERIFIED, g142.support)
        assertTrue(g142.bundledKaslr)
        assertNull(Ek99235Table.forKernel("6.12.58-android16-6-g000000000000-abogki600000000-4k"))
        assertNull(Ek99235Table.forKernel(""))
        assertNull(Ek99235Table.forKernel(null))
    }

    @Test
    fun everyEntryUniqueAndWellFormed() {
        // 9.587：+1（g17aaa32c57d4）→ 18；5.15 多内核支持：+ gd1cdcc28f0f7 / g6cd3806ca286 → 20；
        // 9.652：g142ddad31e60 → 21。
        assertEquals(21, Ek99235Table.ENTRIES.size)
        assertEquals(Ek99235Table.ENTRIES.size, Ek99235Table.ENTRIES.map { it.token }.toSet().size)
        Ek99235Table.ENTRIES.forEach { e ->
            assertTrue(e.token.matches(Regex("g[0-9a-f]{12}")))
            assertTrue(e.file.startsWith("ek99235-") && e.file.endsWith(".profile"))
        }
    }
}
