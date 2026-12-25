package com.extractkit.app

/**
 * 99491 tracefs 标定入口。
 *
 * 9.755 起只产生 Aoki-Shinshi / adapt-honor-fleet 的 105 键档案，结构偏移、KCFI、
 * 符号和 cred 分配点都从当前镜像取得；不再携带 direct-vals 私有字段。
 */
internal object WacomCalib {
    data class Built(
        val json: String,
        val derived: Int,
        val problems: List<String>,
        val notes: List<String>,
    ) {
        val ok: Boolean get() = problems.isEmpty()
    }

    /** 与 payload profile_load 的读入缓冲上限一致，留出 NUL 字节。 */
    const val MAX_PROFILE_BYTES = 32766

    fun build(
        template: String,
        release: String,
        pageSize: Int,
        image: ByteArray,
        relativeBase: Long,
        symbols: Map<String, Long>,
        btf: Btf?,
        credSiteOverride: Int = 0,
    ): Built = TracefsProfile.build(
        release, pageSize, image, relativeBase, symbols, btf, credSiteOverride,
    )

    fun validate(json: String): List<String> = TracefsProfile.validate(json)
}
