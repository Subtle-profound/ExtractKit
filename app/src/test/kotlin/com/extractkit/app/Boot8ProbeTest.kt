package com.extractkit.app

import org.junit.Test
import org.junit.Assume.assumeTrue
import java.io.File

class Boot8ProbeTest {

    @Test
    fun probe() {
        val f = File("C:/Users/Admin/Downloads/boot (8).img")
        assumeTrue("fixture image absent: " + f.path, f.exists())
        val raw = f.readBytes()
        val info = BootImage.parseHeader(raw.copyOfRange(0, 4096))!!
        println("hdr ver=" + info.headerVersion + " koff=" + info.kernelOffset + " ksize=" + info.kernelSize + " page=" + info.pageSize)
        val image = raw.copyOfRange(info.kernelOffset.toInt(), info.kernelOffset.toInt() + info.kernelSize)
        println("release=" + BootImage.kernelRelease(image))
        val found = KallsymsFinder.find(image) { println("  [k] " + it) }
        if (found == null) { println("KALLSYMS=null"); return }
        println("base=0x" + java.lang.Long.toHexString(found.relativeBase) + " numSyms=" + found.numSyms + " markersOff=0x" + Integer.toHexString(found.markersOffset))
        for (k in listOf("uhid_device_add_worker","selinux_state","prepare_creds","sock_alloc_send_pskb","core_pattern","coredump_sysctls","sig_enforce","init_cred","_text")) {
            val v = found.symbols[k]
            println("  %-26s %s".format(k, if (v == null) "MISS" else "0x" + java.lang.Long.toHexString(v)))
        }
    }
}
