package com.kyant.backdrop

import org.intellij.lang.annotations.Language

sealed interface RuntimeShaderCache {

    fun obtainRuntimeShader(key: String, @Language("AGSL") string: String): RuntimeShader
}

internal class RuntimeShaderCacheImpl : RuntimeShaderCache {

    private data class Entry(val key: String, val shaderString: String, val shader: RuntimeShader)

    private val runtimeShaders = mutableMapOf<String, Entry>()

    override fun obtainRuntimeShader(key: String, string: String): RuntimeShader {
        val cached = runtimeShaders[key]
        if (cached != null && cached.shaderString == string) return cached.shader
        val shader = RuntimeShader(string)
        runtimeShaders[key] = Entry(key, string, shader)
        return shader
    }

    fun clear() {
        runtimeShaders.clear()
    }
}
