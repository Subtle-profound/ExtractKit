package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class Compat515ProfilesTest {
    private val cases = listOf(
        Triple("gd1cdcc28f0f7", "5.15.194-android13-8-gd1cdcc28f0f7", 0x750),
        Triple("g6cd3806ca286", "5.15.197-g6cd3806ca286-dirty", 0x798),
    )

    @Test fun profilesAreBundledAndReachableByExactReleaseToken() {
        for ((token, release, cred) in cases) {
            val e992 = Ek99235Table.forKernel(release)
            val e533 = Ek53361Table.forKernel(release)
            assertNotNull(e992); assertEquals(token, e992!!.token); assertEquals(release, e992.release)
            assertNotNull(e533); assertEquals(token, e533!!.token); assertEquals(release, e533.release)
            assertTrue(e992.bundledKaslr); assertTrue(e992.support != Ek99235Table.Support.TESTED)
            assertTrue(!e533.tested && e533.bindMiss == null)
            val file992 = File("src/main/assets/payload/ek99235/profiles/${e992.file}")
            val file533 = File("src/main/assets/payload/ek53361/profiles/${e533.file}")
            assertTrue("missing " + file992, file992.isFile)
            assertTrue("missing " + file533, file533.isFile)
            val p992 = file992.readText()
            val p533 = file533.readText()
            for (text in listOf(p992, p533)) {
                assertTrue(text.contains("release=$release")); assertTrue(text.contains("token=$token"))
            }
            assertTrue(p992.contains("task_cred=0x${cred.toString(16)}")); assertTrue(p992.contains("task_tasks="))
            assertTrue(p992.contains("evd_list=0x40")); assertTrue(p992.contains("tec_class=0x10")); assertTrue(p992.contains("cred_off=0x400"))
            assertTrue(p533.contains("cred_uid_off=0x4")); assertTrue(p533.contains("uhid_waitq_off=0x1170"))
            val config = ConfigGen.PROFILES.firstOrNull { it.release == release }
            assertNotNull(config); assertEquals(cred, config!!.offsets.taskCred)
            assertEquals(if (cred == 0x750) 0x1200 else 0x1480, config.measured.taskAllocBytes)
            assertEquals(0xB0, config.offsets.credSize)
        }
    }
}
