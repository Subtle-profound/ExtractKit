package com.extractkit.app

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.concurrent.BlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Pure lifecycle helpers for the CVE-2026-99491 tracefs raw stream, extracted so the
 * marker/completion/timeout/cancel rules are testable on the JVM without Android.
 *
 * Completion rule: the wait may stop at EOF, or as soon as BOTH the TRAW_NATIVE_RC and
 * TRAW_MODULE markers have arrived (early completion). A nativeRc marker alone never ends
 * the wait. Success additionally requires rc==0 and a live kernelsu module (marker or
 * /proc/modules fallback grep); timeout/cancel/EOF-without-rc never enter the success branch.
 */
internal const val TRAW_EOF = "ek99491tracefsraw-stream-eof"
internal const val TRAW_RC_PREFIX = "TRAW_NATIVE_RC="
internal const val TRAW_MODULE_PREFIX = "TRAW_MODULE="

internal enum class TrawPump { COMPLETE, TIMEOUT, INTERRUPTED }

internal enum class TrawVerdict { OK, TIMEOUT, CANCELLED, INCOMPLETE, NATIVE_RC_NONZERO, MODULE_MISSING }

/** Marker state observed on the native stream. */
internal class TrawMarkers {
    var nativeRc: Int? = null
        private set
    var module: Boolean? = null
        private set
    var eof: Boolean = false
        private set

    /** The wait loop may stop: EOF arrived, or both nativeRc and module markers arrived. */
    val complete: Boolean
        get() = eof || (nativeRc != null && module != null)

    /** Consume one line; returns true when it was a protocol marker rather than log output. */
    fun onLine(line: String): Boolean = when {
        line.startsWith(TRAW_RC_PREFIX) -> {
            line.removePrefix(TRAW_RC_PREFIX).trim().toIntOrNull()?.let { nativeRc = it }
            true
        }
        line.startsWith(TRAW_MODULE_PREFIX) -> {
            module = line.removePrefix(TRAW_MODULE_PREFIX).trim() == "1"
            true
        }
        else -> false
    }

    fun onEof() {
        eof = true
    }

    /**
     * Final verdict. Cancellation and timeout take precedence over every marker, so
     * rc=0 + module=true can never be reported as success when the wait did not complete
     * normally. [fallbackModule] is the /proc/modules grep result (consulted when the
     * module marker is absent or 0).
     */
    fun verdict(fallbackModule: Boolean, timedOut: Boolean = false, cancelled: Boolean = false): TrawVerdict {
        if (cancelled) return TrawVerdict.CANCELLED
        if (timedOut) return TrawVerdict.TIMEOUT
        val rc = nativeRc ?: return TrawVerdict.INCOMPLETE
        if (rc != 0) return TrawVerdict.NATIVE_RC_NONZERO
        val live = module == true || fallbackModule
        return if (live) TrawVerdict.OK else TrawVerdict.MODULE_MISSING
    }
}

/**
 * Blocking poll in short slices, checking coroutine cancellation every round so a cancelled
 * scope stops waiting within one slice. Returns null only on deadline expiry.
 * CancellationException is always rethrown, never turned into a timeout/verdict.
 */
internal suspend fun awaitTrawLine(
    queue: BlockingQueue<String>,
    deadlineNanos: Long,
    sliceMillis: Long = 250L,
): String? {
    while (true) {
        currentCoroutineContext().ensureActive()
        val left = deadlineNanos - System.nanoTime()
        if (left <= 0L) return null
        val wait = minOf(left, TimeUnit.MILLISECONDS.toNanos(sliceMillis))
        val line = try {
            queue.poll(wait, TimeUnit.NANOSECONDS)
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
            currentCoroutineContext().ensureActive()
            // 外部线程中断不是 deadline 到期：不能让调用方把中断判成 TIMEOUT。
            throw ie
        }
        currentCoroutineContext().ensureActive()
        if (line != null) return line
    }
}

/**
 * Pump lines into [markers] until the stream is complete (EOF or both markers) or the deadline
 * expires. Non-marker lines go to [onOutput]. Cancellation propagates as CancellationException.
 */
internal suspend fun pumpTrawStream(
    queue: BlockingQueue<String>,
    deadlineNanos: Long,
    markers: TrawMarkers,
    sliceMillis: Long = 250L,
    onOutput: (String) -> Unit = {},
): TrawPump {
    while (true) {
        val line = try {
            awaitTrawLine(queue, deadlineNanos, sliceMillis)
        } catch (ie: InterruptedException) {
            // 保留中断标志，交还调用方按 INTERRUPTED 处理（不是超时）。
            Thread.currentThread().interrupt()
            return TrawPump.INTERRUPTED
        } ?: return TrawPump.TIMEOUT
        if (line == TRAW_EOF) {
            markers.onEof()
            return TrawPump.COMPLETE
        }
        if (!markers.onLine(line)) onOutput(line)
        if (markers.complete) return TrawPump.COMPLETE
    }
}

/** True when [t] is coroutine cancellation and must be rethrown instead of logged as an error. */
internal fun isCancellation(t: Throwable): Boolean = t is CancellationException
