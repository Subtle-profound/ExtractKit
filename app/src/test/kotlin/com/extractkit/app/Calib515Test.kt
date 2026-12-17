package com.extractkit.app
import org.junit.Test
import java.io.File
class Calib515Test {
 @Test fun probe() {
  val out = StringBuilder()
  for (name in listOf("5.15.194.a", "5.15.197")) {
   try {
    val img = File("D:/deepseek work/analysis/k515/$name.Image").readBytes()
    val kr = KallsymsFinder.find(img)
    if (kr == null) { out.appendLine("find null $name"); continue }
    val r = kr
    val syms = r.symbols
    out.appendLine("===== $name size=${img.size} n=${r.numSyms} base=${r.relativeBase.toString(16)}")
    out.appendLine("release=" + BootImage.kernelRelease(img))
    val btf = BootImage.extractBtf(img)
    out.appendLine("btf=" + btf?.size)
    if (btf != null) { val b = Btf.parse(btf); out.appendLine("Btf parsed=" + (b != null)); if (b != null) { runCatching { out.appendLine("offBtf=" + ConfigGen.offsetsFromBtf(b)) }.onFailure { out.appendLine("offBtf FAIL " + it) } } }
    runCatching { out.appendLine("offCode=" + ConfigGen.offsetsFromCode(img, syms, r.relativeBase)) }.onFailure { out.appendLine("offCode FAIL " + it.stackTraceToString()) }
    val cs = CallSiteFinder.find(img, syms, r.relativeBase)
    if (cs == null) out.appendLine("callfinder null") else { out.appendLine("cs=" + cs); cs.detail.forEach { out.appendLine("  $it") } }
    for (key in listOf("do_timer_create","prepare_creds","copy_process","init_task","selinux_state","panic_on_warn","root_user","init_user_ns","init_ucounts","init_groups","uhid_device_add_worker","sock_alloc_send_pskb","core_pattern","sig_enforce","commit_creds","security_cred_free","prepare_kernel_cred","cred_init","fork_init","init_posix_timers","exit_creds","__sys_setresuid","__arm64_sys_setresuid","kmem_cache_alloc_node","kmem_cache_alloc")) out.appendLine("  sym $key=" + syms[key]?.toString(16))
   } catch (e: Throwable) { out.appendLine("ERR $name " + e.stackTraceToString()) }
  }
  File("D:/deepseek work/analysis/k515/calib_probe.txt").writeText(out.toString())
 }
}