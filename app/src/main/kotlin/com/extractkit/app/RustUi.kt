package com.extractkit.app

import org.json.JSONObject
import android.util.Log

/** JNI façade over ui-rust. Native code is optional during JVM tests; Android ships it. */
internal object RustUi {
    private fun log(level: Int, msg: String, t: Throwable? = null) {
        runCatching {
            when (level) {
                0 -> Log.v("ExtractKitUi", msg, t)
                1 -> Log.i("ExtractKitUi", msg, t)
                else -> Log.e("ExtractKitUi", msg, t)
            }
        }
    }

    private val available: Boolean = runCatching {
        System.loadLibrary("extractkit_ui")
        true
    }.getOrElse { e ->
        log(2, "loadLibrary extractkit_ui failed", e)
        false
    }
    init {
        log(1, "native ui core available=$available")
    }

    fun available(): Boolean = available

    fun snapshot(): String = if (available) runCatching { nativeSnapshot() }.getOrElse {
        log(2, "native snapshot failed", it)
        "{}"
    } else "{}"

    fun call(method: String, args: JSONObject = JSONObject(), nowMs: Long = System.currentTimeMillis()): JSONObject {
        val raw = if (available) runCatching { nativeCall(method, args.toString(), nowMs) }.getOrElse {
            log(2, "native call $method failed", it)
            "{}"
        } else "{}"
        return runCatching { JSONObject(raw) }.getOrElse { JSONObject().put("error", it.message ?: "invalid Rust response") }
    }

    private external fun extractkit_ui_global_snapshot(): String
    private external fun extractkit_ui_global_call(method: String, args: String, nowMs: Long): String

    private fun nativeSnapshot(): String = extractkit_ui_global_snapshot()
    private fun nativeCall(method: String, args: String, nowMs: Long): String = extractkit_ui_global_call(method, args, nowMs)
}
