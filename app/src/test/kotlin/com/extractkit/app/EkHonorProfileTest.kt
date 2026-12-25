package com.extractkit.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class EkHonorProfileTest {
    private fun asset(): File {
        for (root in listOf("src/main/assets", "app/src/main/assets", "../app/src/main/assets")) {
            val f = File(root, EkHonorProfile.ASSET)
            if (f.isFile) return f
        }
        error("official Honor profile asset missing")
    }

    @Test fun `bundled 75 key profile passes the runtime parser gate`() {
        val values = EkHonorProfile.parse(asset().readBytes(), EkHonorProfile.RELEASE)
        assertNotNull(values)
        assertEquals(106, values!!.size)
        assertEquals(0xffffffc0806cf07cUL.toLong(), values["sym_sock_ofree"])
        assertEquals(8L, values["cred_uid_off"])
        assertEquals(0L, values["selinux_enforcing_off"])
    }

    @Test fun `wrong build and malformed profile values fail closed`() {
        val raw = asset().readText()
        val other = EkHonorProfile.RELEASE.dropLast(2) + "4K"
        assertNull(EkHonorProfile.parse(raw.toByteArray(), other))
        assertNull(EkHonorProfile.parse((raw + "\n{}").toByteArray(), EkHonorProfile.RELEASE))
        assertNull(EkHonorProfile.parse(raw.replace(EkHonorProfile.RELEASE, other).toByteArray(), EkHonorProfile.RELEASE))
        assertNull(EkHonorProfile.parse(raw.replace("\"cred_uid_off\"", "\"cred_uid\"").toByteArray(), EkHonorProfile.RELEASE))
        assertNull(EkHonorProfile.parse(raw.replace("\"verified\": 1,", "\"verified\": -1,").toByteArray(), EkHonorProfile.RELEASE))
        assertNull(EkHonorProfile.parse(raw.replace("\"page_size\": 4096,", "").toByteArray(), EkHonorProfile.RELEASE))
        assertNull(EkHonorProfile.parse(raw.replace("\"skb_users_off\": 228,", "\"skb_users_off\": 229,").toByteArray(), EkHonorProfile.RELEASE))
    }

    @Test fun `honor build is never forged as a legacy profile`() {
        assertTrue(EkHonorProfile.isHonor(EkHonorProfile.RELEASE))
        assertFalse(EkHonorProfile.isHonor("6.6.139-android15-8-g160d27909d27-abogki586174352-4K"))
        assertFalse(EkProfileForge.supports143204(EkHonorProfile.RELEASE))
        val gate = File("src/main/kotlin/com/extractkit/app/ChainGate.kt").readText()
        assertTrue(gate.contains("if (EkHonorProfile.isHonor(kernel))"))
        assertTrue(gate.contains("Ek143204.honorProfile(ctx, kernel) != null"))
        val main = File("src/main/kotlin/com/extractkit/app/GlassMainActivity.kt").readText()
        assertTrue(main.contains("ChainGate.block(this, kind, kernel)?.title ?: \"已适配\""))
    }
}
