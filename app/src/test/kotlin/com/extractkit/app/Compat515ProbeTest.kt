package com.extractkit.app
import org.junit.Test
import java.io.File
class Compat515ProbeTest {
 @Test fun probe() {
  val boots = listOf("194a" to "D:/boot/5.15.194-android13-8-gd1cdcc28f0f7.img", "197" to "D:/boot/5.15.197-g6cd3806ca286-dirty.img")
  val images = listOf("5.15.194.a" to "D:/deepseek work/analysis/k515/5.15.194.a.Image", "5.15.197" to "D:/deepseek work/analysis/k515/5.15.197.Image")
  org.junit.Assume.assumeTrue("本机缺少 5.15 探针镜像，跳过一次性兼容性探针", (boots + images).all { File(it.second).isFile })
  val out=StringBuilder()
  for ((tag,path) in boots) {
   val boot=File(path).readBytes()
   val rawbtf=BootImage.extractBtf(boot)
   out.append("=== $tag raw=${rawbtf?.size}\n")
   if(rawbtf==null) continue
   val btf: Btf = Btf.parse(rawbtf)
   val names=listOf("task_struct","cred","k_itimer","file_system_type","trace_event_file","event_trigger_data","hist_trigger_data","trace_event_call","trace_event_class","rt_mutex_waiter","rt_mutex_base","uhid_device","sk_buff","socket","task_group","config_item","tracepoint","trace_array")
   for(n in names){
     val t: Btf.Type? = btf.struct(n)
     if(t==null){out.append("$n MISSING\n");continue}
     out.append("$n id=${t.id} size=0x"+t.size.toString(16)+"\n")
     for(m in t.members) out.append("  +0x"+m.byteOffset.toString(16)+" "+m.name+" : "+btf.describe(m.typeId)+"\n")
   }
   try { out.append("offsetsFromBtf: ${ConfigGen.offsetsFromBtf(btf)}\n") } catch(e:Throwable){out.append("offsetsFromBtf ERR $e\n")}
  }
  File("D:/deepseek work/analysis/k515/btf_probe.txt").writeText(out.toString())
  val gen=StringBuilder()
  for ((tag,path) in images) {
   val img=File(path).readBytes()
   val r=KallsymsFinder.find(img){} ?: continue
   val cs=CallSiteFinder.find(img,r.symbols,r.relativeBase)
   val btf=Btf.parse(BootImage.extractBtf(img)!!)
   gen.append("=== $tag base=${r.relativeBase.toString(16)} num=${r.numSyms}")
   gen.append("cs timer=${cs?.timerOffset} timerLow=${cs?.timerLow21} credLow=${cs?.credLow21} taskLow=${cs?.taskLow21}")
   gen.append("taskSize=${btf.struct("task_struct")?.size?.toString(16)} credSlab=${ConfigGen.credSlabObjectBytes(0xb0).toString(16)}")
   for(n in listOf("do_timer_create","selinux_state","panic_on_warn","root_user","init_user_ns","init_ucounts","init_groups","init_task")) gen.append("sym $n=0x"+(r.symbols[n]?.toString(16) ?: "null"))
   try { gen.append("code=${ConfigGen.offsetsFromCode(img,r.symbols,r.relativeBase)}") } catch(e:Throwable){gen.append("codeERR=$e")}
   for ((st, fields) in listOf("task_struct" to listOf("cred","real_cred","tasks","pid"),"cred" to listOf("uid","suid","gid","fsuid","cap_inheritable","cap_permitted","cap_effective","cap_bset","cap_ambient","security","user","user_ns","ucounts","group_info"),"trace_event_file" to listOf("event_call","tr","triggers"),"event_trigger_data" to listOf("list","private_data","cmd_ops","named_list","name"),"hist_trigger_data" to listOf("event_file"),"trace_event_class" to listOf("system"),"trace_event_call" to listOf("class"),"sk_buff" to listOf("head","data","users"),"uhid_device" to listOf("wait","input","read_list","worker"))) {
    gen.append("BTF $tag $st size=" + (btf.struct(st)?.size?.toString(16) ?: "missing"))
    for (f in fields) gen.append("F $tag $st.$f=" + (btf.memberOffset(st, f)?.toString(16) ?: "missing"))
   }
   for (n in listOf("uhid_device_add_worker","uhid_device_worker","trace_event_reg","global_trace","named_triggers","trigger_hist_cmd","ok_to_free_tracepoints","core_pattern","sig_enforce","prepare_creds","__x64_sys_setresuid","__arm64_sys_setresuid","sock_alloc_send_pskb")) gen.append("RSYM $tag $n=" + (r.symbols[n]?.let { java.lang.Long.toHexString(it).let { h -> if (h.length>8) h.takeLast(8) else h } } ?: "missing"))
  }
  File("D:/deepseek work/analysis/k515/gen_probe.txt").writeText(gen.toString())
 }
}
