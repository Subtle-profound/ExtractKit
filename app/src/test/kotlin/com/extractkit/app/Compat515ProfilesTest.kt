package com.extractkit.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** 5.15 两台机器的 ksyms 不完整：内置表 / 资产 / ConfigGen 都不许谎称已适配（用户 m17381）。 */
class Compat515ProfilesTest {
    private val tokens = listOf("gd1cdcc28f0f7", "g6cd3806ca286")
    private val releases = listOf(
        "5.15.194-android13-8-gd1cdcc28f0f7",
        "5.15.197-g6cd3806ca286-dirty",
    )

    @Test fun incompleteSymbolTablesAreNotAdvertisedAsCompatible() {
        for ((token, release) in tokens.zip(releases)) {
            assertNull("99235 table still lists $token", Ek99235Table.forKernel(release))
            assertNull("53361 table still lists $token", Ek53361Table.forKernel(release))
            assertFalse(Ek99235Table.ENTRIES.any { it.token == token })
            assertFalse(Ek53361Table.ENTRIES.any { it.token == token })
            assertFalse("ksyms still bundled for $release", File("src/main/assets/payload/ksyms/$release.ksyms").isFile)
            assertFalse("99235 profile still bundled for $token",
                File("src/main/assets/payload/ek99235/profiles/ek99235-$token.profile").isFile)
            assertFalse("53361 profile still bundled for $token",
                File("src/main/assets/payload/ek53361/profiles/ek53361-$token.profile").isFile)
            assertNull("ConfigGen still has $release", ConfigGen.BUILTIN_PROFILES.firstOrNull { it.release == release })
        }
        assertTrue("sanity: complete kernels still listed", Ek99235Table.ENTRIES.isNotEmpty() && Ek53361Table.ENTRIES.isNotEmpty())
    }
}