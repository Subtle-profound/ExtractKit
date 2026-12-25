package com.extractkit.app

import android.content.Context
import java.security.MessageDigest

/** 9.745: all 28 boot 6.x images were re-extracted from their own BTF, kallsyms and text. */
internal object WacomBuiltin {
    internal data class Entry(
        val release: String,
        val asset: String,
        val size: Int,
        val sha256: String,
    )

    private const val DIR = "payload/ek99491tracefs/profiles/"

    internal val ENTRIES: List<Entry> = listOf(
        Entry(
            "6.1.128-android14-11-g52c266270871",
            DIR + "ek99491tracefs-6.1.128-android14-11-g52c266270871.json",
            3183,
            "10be2b4aa1cfd87e2806816b3c094d9471a89607774bfbebe3e06d005233b831",
        ),
        Entry(
            "6.1.128-android14-11-gdb3dc12cc397",
            DIR + "ek99491tracefs-6.1.128-android14-11-gdb3dc12cc397.json",
            3183,
            "a1718159bab07e7f69bfc1fca17a30fee4ba988305d6385e9bb6e3eaec5d7343",
        ),
        Entry(
            "6.1.157-android14-11-g01d7b7f7ad74",
            DIR + "ek99491tracefs-6.1.157-android14-11-g01d7b7f7ad74.json",
            3184,
            "466830fb53fac1b21b1406524079925bf1d58a88e75a3a8a969d2cab2a2974f4",
        ),
        Entry(
            "6.1.157-android14-11-g08de1e2b38ba",
            DIR + "ek99491tracefs-6.1.157-android14-11-g08de1e2b38ba.json",
            3184,
            "70e69e16f2913dc0bb7d27487ae46a552ed82948fbff35a2844c4a1347775f4b",
        ),
        Entry(
            "6.1.157-android14-11-g12ec16899c1d",
            DIR + "ek99491tracefs-6.1.157-android14-11-g12ec16899c1d.json",
            3183,
            "baa07da733d7f063ce7b16c83e2b503c89c798632f73f32eace10be11df740c8",
        ),
        Entry(
            "6.1.157-android14-11-g17aaa32c57d4",
            DIR + "ek99491tracefs-6.1.157-android14-11-g17aaa32c57d4.json",
            3183,
            "b62c57cff9c9c09c59428ad87ad0245c00e4aa56f59d03acf75fffa59656773e",
        ),
        Entry(
            "6.1.157-android14-11-g2646292297b1",
            DIR + "ek99491tracefs-6.1.157-android14-11-g2646292297b1.json",
            3183,
            "9e94cd01c5c6004fbe2f9e3d401c304bf19af36e60dce78fd67bd66cef16d1de",
        ),
        Entry(
            "6.1.157-android14-11-g3306a328b7be",
            DIR + "ek99491tracefs-6.1.157-android14-11-g3306a328b7be.json",
            3184,
            "1b5f7bad935dc9e05d163ee59e05e2f6efa2043135a23a797b9856ebca601ded",
        ),
        Entry(
            "6.1.157-android14-11-g8ad5c88ab453",
            DIR + "ek99491tracefs-6.1.157-android14-11-g8ad5c88ab453.json",
            3183,
            "8b1d040c04ed91df17ceeb13b5efccd504db72b14a8fa01888cd0c5588e2384c",
        ),
        Entry(
            "6.1.157-android14-11-gaaa383620ebf",
            DIR + "ek99491tracefs-6.1.157-android14-11-gaaa383620ebf.json",
            3183,
            "4bf151c5cf6968846f25dfecce4f36f4d8cb135b52c7beaa71ff9783009ccc46",
        ),
        Entry(
            "6.1.157-android14-11-gce4c681b9fb2",
            DIR + "ek99491tracefs-6.1.157-android14-11-gce4c681b9fb2.json",
            3183,
            "50ee0c47ede140bb3af9a370d40225fbf8c9bf1e215c45ee40104b68daf2423d",
        ),
        Entry(
            "6.1.157-android14-11-gce4e205aeafb",
            DIR + "ek99491tracefs-6.1.157-android14-11-gce4e205aeafb.json",
            3183,
            "0b5ae8c19a01c169680d93fd6ff811ceab1fc75231c3366c1d27e07452df880b",
        ),
        Entry(
            "6.1.157-android14-11-geea2a15bc40e",
            DIR + "ek99491tracefs-6.1.157-android14-11-geea2a15bc40e.json",
            3183,
            "39ad47cf6d737c2f46988629c9385474b2fbf086db259e4e9848be1284796ca5",
        ),
        Entry(
            "6.1.157-android14-11-maybe-dirty",
            DIR + "ek99491tracefs-6.1.157-android14-11-maybe-dirty.json",
            3179,
            "50a34e3eced256831150d74a7af2411de398ba4c8978199c47a8006b6b1150d3",
        ),
        Entry(
            "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k",
            DIR + "ek99491tracefs-6.12.58-android16-6-g142ddad31e60-abogki576095858-4k.json",
            3238,
            "b92464c00ef7ff38af914c74ff3bcc4eb4265403c48e8ad60d1fc0e2bc3c86df",
        ),
        Entry(
            "6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k",
            DIR + "ek99491tracefs-6.12.58-android16-6-g42fcf008ff5c-abogki504518581-4k.json",
            3238,
            "1c40c9c5439451301208aa44106e2938b006bcbc554bd3255bf9219805986d76",
        ),
        Entry(
            "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k",
            DIR + "ek99491tracefs-6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k.json",
            3238,
            "3a3da1613d62f246e4b4b232939e520cbe1ac6c97cd800d4e58486a2e6c71260",
        ),
        Entry(
            "6.12.69-android16-6-g5fd39602326e-ab16372235-4k",
            DIR + "ek99491tracefs-6.12.69-android16-6-g5fd39602326e-ab16372235-4k.json",
            3228,
            "fb9536d9bc9ac97f90c5e92e70a535f00b9604d29a7f8f9ace20cbb0da917087",
        ),
        Entry(
            "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k",
            DIR + "ek99491tracefs-6.12.81-android16-6-g890797cbdad4-abogki586174351-4k.json",
            3238,
            "4abe73eee75578a482d4044e72b61758a3ed79ca6068ef4e8dd0d0b9559fae7f",
        ),
        Entry(
            "6.6.118-android15-8-g0908354dac1b-ab16143355-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-g0908354dac1b-ab16143355-4k.json",
            3209,
            "17725a23d3c9443e371569640870a4ef7e61b579c4015f1b714dc2005a7dd440",
        ),
        Entry(
            "6.6.118-android15-8-g554929766a0d-abogki544555896-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-g554929766a0d-abogki544555896-4k.json",
            3219,
            "322a09e8e1ab503ad7fd19ec2f8ec05f3180960895380db8d29d11b9b3b67fd6",
        ),
        Entry(
            "6.6.118-android15-8-g893e848657cc-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-g893e848657cc-4k.json",
            3187,
            "c887b9c6d78d0a7bdbe6a1fbb5c4dfde4e58f5fac706df4a1aa13e6d072e5650",
        ),
        Entry(
            "6.6.118-android15-8-ga812a1946391-abogki576098434-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-ga812a1946391-abogki576098434-4k.json",
            3219,
            "9892a9fb25f4e0c9b2e2b14973171a12cad7725ef5c6d79ca5035b06ef14cd76",
        ),
        Entry(
            "6.6.118-android15-8-gf17133276a57-abogki518694926-4k",
            DIR + "ek99491tracefs-6.6.118-android15-8-gf17133276a57-abogki518694926-4k.json",
            3219,
            "595904c2189f4bb545d57e11b5c3c487911061346432614fc5d523ae1606a5b1",
        ),
        Entry(
            "6.6.139-android15-8-g160d27909d27-abogki586174352-4k",
            DIR + "ek99491tracefs-6.6.139-android15-8-g160d27909d27-abogki586174352-4k.json",
            3219,
            "3a1430f0661a6aad8c7dca98d1481f153555eb39d5b96df78490ec3dfd4db6c9",
        ),
        Entry(
            "6.6.30-android15-8-g1717db422626-abogki388572729-4k",
            DIR + "ek99491tracefs-6.6.30-android15-8-g1717db422626-abogki388572729-4k.json",
            3218,
            "8d5ed191e75c98e24386f0b5e9a8bf7e439615398fd062c71a601f10e13bd9d0",
        ),
        Entry(
            "6.6.30-android15-8-ge59d9bc7b81b-4k",
            DIR + "ek99491tracefs-6.6.30-android15-8-ge59d9bc7b81b-4k.json",
            3185,
            "c22b73d72262f5f462ec5821451750c0465115bc3eb1a9d0f7ebfd245c5a2fb3",
        ),
        Entry(
            "6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k",
            DIR + "ek99491tracefs-6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k.json",
            3217,
            "9505968cd89c1e9a20b87ed981852a98196b24e0f1ca9da44850019eff785945",
        ),
    )

    /** Exact match only: the payload compares uname().release verbatim. */
    internal fun forKernel(kernel: String): Entry? =
        ENTRIES.firstOrNull { RelMatch.same(it.release, kernel) }

    internal fun releases(): List<String> = ENTRIES.map { it.release }

    /** Verify pinned bytes before handing a bundled profile to calibration. */
    internal fun bytes(ctx: Context, e: Entry): ByteArray? {
        val b = runCatching { ctx.assets.open(e.asset).use { it.readBytes() } }.getOrNull() ?: return null
        if (b.size != e.size) return null
        if (!sha256(b).equals(e.sha256, ignoreCase = true)) return null
        return b
    }

    private fun sha256(b: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(b)
        val sb = StringBuilder(d.size * 2)
        for (x in d) sb.append(String.format("%02x", x.toInt() and 0xff))
        return sb.toString()
    }
}
