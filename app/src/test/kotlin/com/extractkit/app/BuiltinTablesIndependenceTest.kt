package com.extractkit.app

import org.junit.Assert.*
import org.junit.Test

/**
 * 9.536（用户 m26363「每个链路单独一张内置表，app 显示也是对应链路的」）：
 * 四条链路各有独立内置表，彼此不混用。
 */
class BuiltinTablesIndependenceTest {

    @Test fun `99235 table has its own entries and pretty`() {
        assertTrue(Ek99235Table.ENTRIES.size >= 9)
        val g160 = Ek99235Table.ENTRIES.first { it.token == "g160d27909d27" }
        assertEquals("6.6.139-android15-8-g160d27909d27", Ek99235Table.pretty(g160))
        assertEquals("g160d27909d27", Ek99235Table.forKernel(g160.release)?.token)
    }

    @Test fun `99235 and 53361 tables are distinct objects`() {
        // 同 token 的两条 release 必须逐字相同，但表对象/profile 文件名不同链
        val tok = "g554929766a0d"
        val e99 = Ek99235Table.ENTRIES.first { it.token == tok }
        val e61 = Ek53361Table.ENTRIES.first { it.token == tok }
        assertEquals(e99.release, e61.release)
        assertTrue(e99.file.startsWith("ek99235-"))
        assertTrue(e61.file.startsWith("ek53361-"))
        assertNotEquals(e99.file, e61.file)
    }

    @Test fun `99235 token not in table returns null`() {
        assertNull(Ek99235Table.forKernel("6.6.99-android15-gdeadbeef1234"))
    }
}