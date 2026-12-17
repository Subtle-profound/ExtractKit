package com.extractkit.app

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** JVM tests for the 99491 tracefs raw stream lifecycle (markers, completion, timeout, cancel, +x flags). */
class Ek99491LifecycleTest {
    private fun deadlineIn(millis: Long): Long = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis)

    @Test
    fun rcZeroPlusModulePlusTimeoutNeverSucceeds() = runBlocking {
        val markers = TrawMarkers()
        markers.onLine("TRAW_NATIVE_RC=0")
        markers.onLine("TRAW_MODULE=1")
        markers.onEof()
        assertTrue(markers.complete)
        assertEquals(TrawVerdict.OK, markers.verdict(fallbackModule = false))
        // rc=0 + module live in hand, but the wait did not finish in time: still a timeout, never OK.
        assertEquals(TrawVerdict.TIMEOUT, markers.verdict(fallbackModule = true, timedOut = true))
        // Even when both markers already sit in the queue, an expired deadline must return TIMEOUT.
        val q = LinkedBlockingQueue<String>()
        q.put("TRAW_NATIVE_RC=0")
        q.put("TRAW_MODULE=1")
        val m2 = TrawMarkers()
        val out = mutableListOf<String>()
        val pumped = pumpTrawStream(q, deadlineIn(-1), m2, sliceMillis = 20, onOutput = { out.add(it) })
        assertEquals(TrawPump.TIMEOUT, pumped)
        assertEquals(TrawVerdict.TIMEOUT, m2.verdict(fallbackModule = true, timedOut = true))
        assertEquals(emptyList<String>(), out)
    }

    @Test
    fun nonzeroRcNeverSucceedsEvenWhenModuleIsLive() = runBlocking {
        val markers = TrawMarkers()
        val q = LinkedBlockingQueue<String>()
        q.put("TRAW_NATIVE_RC=2")
        q.put("TRAW_MODULE=1")
        q.put(TRAW_EOF)
        val pumped = pumpTrawStream(q, deadlineIn(5_000), markers, sliceMillis = 20)
        assertEquals(TrawPump.COMPLETE, pumped)
        assertEquals(2, markers.nativeRc)
        assertEquals(TrawVerdict.NATIVE_RC_NONZERO, markers.verdict(fallbackModule = true))
        // module marker says 0 while the /proc/modules fallback grep finds kernelsu: rc!=0 still fails.
        val m = TrawMarkers()
        m.onLine("TRAW_NATIVE_RC=1")
        m.onLine("TRAW_MODULE=0")
        assertEquals(TrawVerdict.NATIVE_RC_NONZERO, m.verdict(fallbackModule = true))
    }

    @Test
    fun bothMarkersCompleteEarlyWithoutWaitingForEof() = runBlocking {
        val q = LinkedBlockingQueue<String>()
        q.put("banner line")
        q.put("TRAW_NATIVE_RC=0")
        q.put("TRAW_MODULE=1")
        // No TRAW_EOF and no further lines: completion must not wait for the 30s deadline.
        val markers = TrawMarkers()
        val out = mutableListOf<String>()
        val started = System.nanoTime()
        val pumped = pumpTrawStream(q, deadlineIn(30_000), markers, sliceMillis = 1_000, onOutput = { out.add(it) })
        val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        assertEquals(TrawPump.COMPLETE, pumped)
        assertTrue("early completion took " + elapsedMs + "ms", elapsedMs < 2_000)
        assertEquals(listOf("banner line"), out)
        assertFalse(markers.eof)
        assertEquals(TrawVerdict.OK, markers.verdict(fallbackModule = false))
    }

    @Test
    fun rcMarkerAloneStillWaitsAndTimesOut() = runBlocking {
        val q = LinkedBlockingQueue<String>()
        q.put("TRAW_NATIVE_RC=0")
        val markers = TrawMarkers()
        val started = System.nanoTime()
        val pumped = pumpTrawStream(q, deadlineIn(150), markers, sliceMillis = 20)
        val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        assertEquals(TrawPump.TIMEOUT, pumped)
        assertTrue("should have waited for the deadline, took " + elapsedMs + "ms", elapsedMs >= 100)
        assertEquals(0, markers.nativeRc)
        assertFalse(markers.complete)
        assertFalse(markers.eof)
        assertEquals(TrawVerdict.TIMEOUT, markers.verdict(fallbackModule = true, timedOut = true))
        // Without a timeout the /proc/modules fallback can supply the missing module evidence.
        assertEquals(TrawVerdict.OK, markers.verdict(fallbackModule = true))
        assertEquals(TrawVerdict.MODULE_MISSING, markers.verdict(fallbackModule = false))
        // Markers check: both are required for early completion.
        val m = TrawMarkers()
        m.onLine("TRAW_NATIVE_RC=0")
        assertFalse(m.complete)
        m.onLine("TRAW_MODULE=0")
        assertTrue(m.complete)
        assertEquals(TrawVerdict.MODULE_MISSING, m.verdict(fallbackModule = false))
    }

    @Test
    fun eofWithoutRcIsIncompleteAndNotSuccess() = runBlocking {
        val q = LinkedBlockingQueue<String>()
        q.put("TRAW_MODULE=1")
        q.put(TRAW_EOF)
        val markers = TrawMarkers()
        val pumped = pumpTrawStream(q, deadlineIn(5_000), markers, sliceMillis = 20)
        assertEquals(TrawPump.COMPLETE, pumped)
        assertTrue(markers.eof)
        assertEquals(TrawVerdict.INCOMPLETE, markers.verdict(fallbackModule = true))
    }

    @Test
    fun cancellationIsRethrownFromBlockingWait() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val queue = LinkedBlockingQueue<String>()
        val caught = AtomicReference<Throwable?>(null)
        val finishedNormally = AtomicBoolean(false)
        val job = launch(Dispatchers.Default) {
            started.complete(Unit)
            try {
                pumpTrawStream(queue, deadlineIn(60_000), TrawMarkers(), sliceMillis = 50)
                finishedNormally.set(true)
            } catch (t: Throwable) {
                caught.set(t)
                throw t
            }
        }
        started.await()
        Thread.sleep(120) // let the coroutine sit inside queue.poll
        job.cancelAndJoin()
        assertTrue(job.isCancelled)
        assertFalse("pump must not return normally on cancellation", finishedNormally.get())
        val t = caught.get()
        assertNotNull("CancellationException must escape pumpTrawStream", t)
        assertTrue("expected CancellationException, got " + t, t is CancellationException)
        assertTrue(isCancellation(t!!))
        assertFalse(isCancellation(RuntimeException("boom")))
    }

    @Test
    fun alreadyCancelledCoroutineThrowsBeforePolling() = runBlocking {
        val queue = LinkedBlockingQueue<String>()
        queue.put("TRAW_NATIVE_RC=0")
        val caught = AtomicReference<Throwable?>(null)
        val finishedNormally = AtomicBoolean(false)
        val job = launch(Dispatchers.Default) {
            try {
                // Self-cancel: the next ensureActive() inside the wait must throw before any poll result is used.
                currentCoroutineContext()[Job]!!.cancel()
                pumpTrawStream(queue, deadlineIn(60_000), TrawMarkers(), sliceMillis = 50)
                finishedNormally.set(true)
            } catch (t: Throwable) {
                caught.set(t)
            }
        }
        job.join()
        assertTrue(job.isCancelled)
        assertFalse(finishedNormally.get())
        assertTrue("expected CancellationException, got " + caught.get(), caught.get() is CancellationException)
    }

    @Test
    fun directlyExecutedAssetsArePushedExecutable() {
        val byDest = Ek99491TracefsRaw.fileList().associate { it.second to it.third }
        assertTrue(byDest.getValue("/data/local/tmp/ek99491_launcher.sh"))
        assertTrue(byDest.getValue("/data/local/tmp/ek99491_stage1"))
        assertTrue(byDest.getValue("/data/local/tmp/ek99491_stage2"))
        assertTrue(byDest.getValue("/data/local/tmp/ek_patch"))
        assertTrue(byDest.getValue("/data/local/tmp/ksud"))
        assertTrue(byDest.getValue("/data/local/tmp/ek_root.sh"))
        assertFalse(byDest.getValue("/data/local/tmp/ek99491_kernel.ko"))
    }

    @Test
    fun noReleaseOrImportedSymsIsEverSupported() {
        val releases = listOf(
            "", " ", "6.1.157-android14-11-g17aaa32c57d4", "6.1.128-android14-11-g52c266270871",
            "6.1.128-android14-11-gdb3dc12cc397", "6.1.157-android14-11-g08de1e2b38ba",
            "6.1.157-android14-11-g2646292297b1", "6.1.157-android14-11-g3306a328b7be",
            "6.1.157-android14-11-g8ad5c88ab453", "6.1.157-android14-11-gaaa383620ebf",
            Ek99491Symbols.CALIBRATED_RELEASE, "6.6.127-android15-11-g893e",
            "6.1.157-android14-11-g17aaa32c57d4-abogkiTestSuffix",
            "6.12.58-android16-6-g142ddad31e60-abogki576095858-4k", "imported-syms", "../etc/passwd", "\u0000",
        )
        assertTrue(Ek99491TracefsRaw.ENTRIES.isEmpty())
        for (rel in releases) {
            assertNull("forKernel must refuse: $rel", Ek99491TracefsRaw.forKernel(rel))
            assertFalse("supports must refuse: $rel", Ek99491TracefsRaw.supports(rel))
            val plan = Ek99491Symbols.planFor(rel)
            assertEquals(Ek99491Symbols.REASON_STRUCTURALLY_UNSUPPORTED, plan.reason)
            assertTrue(Ek99491Symbols.label(plan).contains("结构上不支持"))
        }
    }

    @Test
    fun runRefusesBeforeStagingAndNeverReportsOk() = runBlocking {
        val logs = mutableListOf<String>()
        val stages = mutableListOf<String>()
        val outcome = Ek99491TracefsRaw.run(null, { logs.add(it) }, { stages.add(it) })
        assertFalse("raw run must never succeed", outcome.ok)
        assertEquals("TRAW_STRUCTURALLY_UNSUPPORTED", outcome.stage)
        assertTrue(outcome.detail.contains("结构上不支持"))
        assertTrue(outcome.verify.isEmpty())
        assertTrue(logs.isNotEmpty())
        for (t in logs + stages) {
            assertFalse(t.contains("TRAW_OK"))
            assertFalse(t.contains("TRAW_MODULE=1"))
        }
        // Structural lock: the raw object has no shell/staging entry point left at all.
        val src = File("src/main/kotlin/com/extractkit/app/Ek99491TracefsRaw.kt").readText()
        assertFalse("raw module must not call Shell", src.contains("Shell."))
        assertFalse("raw module must not start launcher", src.contains("launcher.sh") && src.contains("\$LAUNCHER"))
        assertFalse("raw module must not push files", src.contains("pushFile"))
        assertFalse("raw module must not stream a native stage", src.contains("stream("))
        assertFalse("raw module must not stage kernel module", src.contains("ek_patch ") || src.contains("finit_module"))
    }
}
