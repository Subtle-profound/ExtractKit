package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Ek98937KernelsTest {
    @Test fun tableListsKernelReleasesNotPayloadFiles() {
        assertEquals(24, Ek98937.KERNELS.size)
        assertEquals(Ek98937.KERNELS.size, Ek98937.KERNELS.distinct().size)
        Ek98937.KERNELS.forEach { rel ->
            assertTrue(rel, Regex("^[0-9]+\\.[0-9]+\\.[0-9]+.*").matches(rel))
            assertTrue(rel, !rel.endsWith(".ko") && !rel.contains("/"))
        }
    }

    @Test fun everyBundledKernelResolvesAnLkmExceptUnsupportedBaseline() {
        Ek98937.KERNELS.filter { it != "5.4.295-qgki-g0fb2656b2b50" }.forEach { rel ->
            assertTrue(rel, Ek98937.lkmAsset(rel) != null)
        }
        assertNull(Ek98937.lkmAsset("5.4.295-qgki-g0fb2656b2b50"))
    }

    @Test fun deviceReleaseIsInTable() {
        assertTrue(Ek98937.KERNELS.contains("6.6.118-android15-8-g554929766a0d-abogki544555896-4k"))
    }
}
