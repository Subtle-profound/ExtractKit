# symlib —— 跨链共用的内核索引

这里只放与具体漏洞链无关、且需要随包的共用资产。自 9.738 起，完整符号表的独立 gzip 基准不再放在这里，也不会进入 APK。

## linux_kernel_index.tsv

- 用途：`OtaKernelIndex` 用它把厂商 OTA 包里的内核串对到 release / 设备型号；表头与列序见该文件首行。
- 数据源 = honor-img 仓库 `honor_img_index.db` 的导出。
- 读取方：`OtaKernelIndex.kt` 只读解析，不落盘。

## 完整符号表放在哪里

- **随包运行表**：`payload/ksyms/ek-g<token>.ksyms`，共 31 份，内容是该内核完整 kallsyms（`NAME 0xADDR`，带 `# release=` / `# names=` 两行头）。五条启用链都读这一份，APK 只保留这一整套。
- **测试基准**：`app/src/test/resources/kallsyms/<token>.ksg`，共 31 份，同一全表的 gzip（不带注释头），只供 `Ek53361SymTableCoverageTest` 逐名逐址对账，不进入 APK，不参与运行。
- 两份都由 `tools/gen-full-syms.py --apply` 从同一全表生成；不要把 `.ksg` 再放到 `app/src/main/assets/`。
- 旧 53361 `full-*.ksg` 下发分支已在 9.738 删除：所选的完整 `ek-g<token>.ksyms` 自己就是全量，无需在设备上解压第二份。

## 新增一份表

1. 从官方 boot.img 抽 kallsyms 到 `analysis/boot-kallsyms/<release>.txt`（`tools/find-kallsyms.py` 或官方 timer 提取流程）。
2. 运行 `python tools/gen-full-syms.py --apply`：写随包 `.ksyms`、测试资源 `.ksg` 与 `UND_UNION.txt`。
3. `python tools/gen-sums.py --write` 重建两份 `SHA256SUMS.txt`，再跑 `:app:testDebugUnitTest` 与 Release 打包，确认 APK 不含 `symlib/kallsyms` / `.ksg`。
