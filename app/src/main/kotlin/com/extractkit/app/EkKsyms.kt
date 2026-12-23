package com.extractkit.app

import android.content.Context

/**
 * 共用内核符号表。
 *
 * 随包完整全量表统一放 [ASSET_DIR]，文件名 ek-<token>.ksyms（token = uname -r 里的 g<12 位>）。
 * 任何链在 kopatch 前都从同一处取表：本机标定生成的表优先（EkSymsStore），否则回落随包资产。
 * 设备侧不共享目录 —— 各链推自己的 $DIR/ksyms，避免跨链清目录时互相删表。
 */
internal object EkKsyms {
    const val ASSET_DIR = "payload/ksyms"

    fun fileName(token: String): String = "ek-$token.ksyms"

    fun assetPath(token: String?): String? =
        token?.trim()?.takeIf { it.isNotEmpty() }?.let { "$ASSET_DIR/${fileName(it)}" }

    fun readAsset(ctx: Context, token: String?): ByteArray? {
        val p = assetPath(token) ?: return null
        return runCatching { ctx.assets.open(p).use { it.readBytes() } }.getOrNull()
    }

    /** 本机标定优先；调用方已经取过 local 时直接传入，避免重复读盘。 */
    fun resolve(ctx: Context, kernel: String, token: String?, local: ByteArray? = null): ByteArray? {
        if (local != null && local.isNotEmpty()) return local
        val calibrated = EkSymsStore.textFor(ctx, kernel)
        if (calibrated != null && calibrated.isNotEmpty()) return calibrated
        return readAsset(ctx, token)
    }

}
