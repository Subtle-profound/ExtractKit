# symlib —— 所有链路共用的内核符号库

这里只放**与具体漏洞链无关**的资产：一颗内核的全量符号表、内核索引。链私有、格式私有的东西
（53361 的精简表 `payload/ek53361/ksyms/*.ksyms`、99491 的 `ko-syms-<release>.txt`）留在各自链目录，
因为它们的表头/排序/合并约定只服务于那一条链。

## kallsyms/<token>.ksg

- 内容：一颗内核的全量 kallsyms，按 `NAME 0xADDR` 一行一条，**地址序**（与内核 kallsyms 同序），LF 行尾，gzip -9。
- `<token>` = 内核 release 里的 `g<12 位哈希>`，例如 `6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k` → `g082e5a98dac1.ksg`。
- 地址是**链接期地址**（`0xffffffc0…`）。消费方自己加 slide：`bindko` 的最后一个参数就是 slide。
- 文法来自 `payload/ek53361/ek53361_post.sh:486-489`：引擎按空格切词、先到先得；`/proc/kallsyms` 的 `ADDR TYPE NAME`
  原样喂进去会把地址当名字，绑到 0 个。
- 校验：每份表都应与同 build 的精简表逐名同址（`Ek53361SymTableCoverageTest` 在编译期钉住这条）。

## linux_kernel_index.tsv

- 用途：`OtaKernelIndex` 用它把厂商 OTA 包里的内核串对到 release / 设备型号；表头与列序见该文件首行。
- 数据源 = honor-img 仓库 `honor_img_index.db` 的导出。

## 谁来读

| 资产 | 读取方 | 落点 |
|---|---|---|
| `kallsyms/<token>.ksg` | `Ek53361.kt`（全量表兜底） | 推到 `/data/local/tmp/ek53361/ksyms/full-<token>.ksg`，post.sh 解压成 `.ksyms` |
| `linux_kernel_index.tsv` | `OtaKernelIndex.kt` | 只读解析，不落盘 |

新链要引用全量表时，直接 `assets.open("symlib/kallsyms/" + token + ".ksg")`，不要在自己目录里再存一份。

## 新增一份表

1. 从 boot.img 的 arm64 Image 抽 kallsyms（`tools/find-kallsyms.py`，Kotlin 侧同实现 `KallsymsFinder`）。
2. 转成 `NAME 0xADDR`（`ADDR TYPE NAME` 输入要换列，别忘 CRLF）。
3. `gzip -9` 存成 `kallsyms/<token>.ksg`。
4. `python tools/gen-sums.py --write` 重建两份 `SHA256SUMS.txt`，再跑 `:app:testDebugUnitTest`。