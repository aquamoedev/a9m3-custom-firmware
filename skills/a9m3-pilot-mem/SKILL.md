---
name: a9m3-pilot-mem
description: 核对 ILCE-9M3 4.00 原厂与机身 appFw.so、CP 启动布局和排除区，开发与测试 Pilot ABI v2 离线 fixture、进程内 AP 后端、CP 物理 DMA/UIPC v4 读写后端与 4 KiB CP 记录。
---

# A9M3 Pilot 内存核验

先区分三种坐标：**文件偏移**用于读取原厂镜像；**链接 VA** 由 ELF 段给出，不含运行时加载偏移；**fixture 地址**只标识主机测试存储。三者不要混用。

## 原厂镜像：只读核对

从仓库根目录运行。需要 Python 3 和 pyelftools；编译测试另需 ziglang。原厂文件不随仓库分发。脚本首先核对长度（97,216,960 字节）和完整 SHA-256（`81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d`），再解析同一份字节快照。

```powershell
$py = '..\a9m3-looks-port\.venv\Scripts\python.exe'
$img = '..\unpacked\a9m3_fw\firmware.tar_unpacked\0700_part_image\dev\nflasha15_unpacked\lib\appFw.so'
$audit = 'skills/a9m3-pilot-mem/scripts/check_appfw.py'
& $py -B $audit $img layout
& $py -B $audit $img check 0 4 --expect 7f454c46 --replacement 7f454c46
& $py -B $audit $img check --file-offset 0x4979158 1
```

4.00 原厂 `PT_LOAD` 实测如下，均为左闭右开区间，`p_align = 0x10000`：

| 权限 | 文件偏移 | 有文件字节的链接 VA | 全部内存的链接 VA |
|---|---|---|---|
| R-X | `[0, 0x4978d7d)` | `[0, 0x4978d7d)` | `[0, 0x4978d7d)` |
| RW- | `[0x4979158, 0x5cb61d0)` | `[0x4989158, 0x5cc61d0)` | `[0x4989158, 0x9573500)` |

最后一条命令应将文件偏移 `0x4979158` 映射到 VA `0x4989158`。从 `0x5cc61d0` 开始的零填充区没有对应文件字节。查询（1–4096 字节）必须完整落在唯一可读段的文件支持部分；`--expect`（1–64 字节）逐字节比较，`--replacement` 只检查等长。身份、边界或预期不符均以非零码退出；脚本不会写镜像。

## 模块与运行时的分工

- [pilot.h](../../sdk/pilot.h) 定义 `PilotApi` 与嵌套的 `PilotCpMemApi`。[pilot_mod_util.h](../../sdk/pilot_mod_util.h) 先检查 ABI 版本、表长、能力位和函数指针；使用异步接口时另查 `pm_has_cp_async`。`pm_cp_patch_idempotent` 先判目标值，再比较 stock，只在成功修改或跳过时更新对应计数。
- [native/pilot](../../native/pilot/) 提供 **offline fixture**。单一所有者打开后才发布表；重复打开返回同一张表，不累计引用。关闭前停止提交并撤回表；关闭会等已接受的任务和回调结束，回调内勿调用关闭。
- AP：两个独立的 8192 字节分配模拟 RO/RW 段。读限 4096 字节，patch 限 64 字节且要求 expected 匹配；同值跳过写入。RO 上临时切换保护，写后恢复；开启写权限失败则保留原值，恢复失败则释放映射并停用 AP，需关闭后重新打开 fixture。
- CP：DATA/CODE 独立窗口，各 8192 字节；单次传输上限 4096 字节，跨界及与 CODE 保留区有交集的请求均被拦截。DATA 直接复制；CODE 经 fixture 的 UIPC v4 内联帧模型处理，每帧载荷最多 2048 字节，只发送有差异的块。回读不符返回 `PILOT_STATUS_IO`，不承诺回滚。异步入队复制输入，最终状态由工作线程回调报告；调用方须让 `user_data` 存活至回调结束。

最小 C 模块（仅以 fixture 的 `PILOT_AP_RO` 逻辑起点 `0x10000` 演示；不是原厂 VA）：

```c
#include "pilot_mod_util.h"
PILOT_DECLARE_MODULE_MODEL();

PilotStatus pilot_module_init(const PilotApi *api)
{
    uint8_t sample;
    if (!pm_has_appfw_memory(api)) return PILOT_STATUS_UNSUPPORTED;
    return api->memory_read(0x10000u, &sample, sizeof(sample));
}
```

## 编译与回归

以下从仓库根目录执行，沿用上文的 `$py`。单独编译译码器的示例生成一个临时对象并在成功后删除；测试套件自行管理临时编译产物，Zig 缓存复用 `build` 下的两个目录。

```powershell
$env:ZIG_GLOBAL_CACHE_DIR = "$PWD/build/zig-cache"
$env:ZIG_LOCAL_CACHE_DIR  = "$PWD/build/zig-local"
New-Item -ItemType Directory -Force build | Out-Null
$obj = Join-Path "$PWD/build" ("pilot-frame-{0}.o" -f [guid]::NewGuid())
& $py -m ziglang cc -std=c11 -Wall -Wextra -Werror -target thumb-freestanding-eabi -mcpu="cortex_r5" -ffreestanding -Isdk -Inative/pilot -c native/pilot/pilot_frame.c -o $obj
if ($LASTEXITCODE) { throw 'CP 编译失败' }
Remove-Item -LiteralPath $obj
& $py -B tests/test_pilot_mem_audit.py -v
& $py -B tests/test_pilot_sdk.py -v
& $py -B tests/test_pilot_runtime.py -v
```

**已离线验证：** 原厂镜像身份和段布局、SDK 的 ABI 与模型标识、主机上 AP 页保护和故障回退、CP 窗口与差异拆帧、回读故障和异步回调。运行时套件用 `-DPILOT_TESTING` 构建并执行主机程序；另以 `-Wall -Wextra -Werror` 编译四个 AArch64 Linux musl AP 对象，以及独立的 Cortex-R5 Thumb CP 译码器对象。交叉编译不执行这些对象。

运行时套件还会静态链接下文三个一期程序和二期 `pilot-ro`，检查 `ET_EXEC`、架构及无 `PT_INTERP` / `PT_DYNAMIC`。默认回归不连接相机。二期扩展测试额外需要 Unicorn，用于离线重放原厂启动映射。

本次 Windows 的 venv 启动器指向已失效的基础解释器。若遇到同样的 `No Python at`，将 `$py` 设为当前可用的同架构 CPython 3.12.14，并在本次 PowerShell 进程设置 `$env:PYTHONPATH = (Resolve-Path '..\a9m3-looks-port\.venv\Lib\site-packages').Path`。本次复用了 venv 的 ziglang 0.13.0、Paramiko 和 pyelftools，未改动 venv。

## 2026-12-12 真机记录 · ILCE-9M3，4.00 基础上的扩展镜像

### 通道与运行环境

- 日常 [ssh_a9m3.py](../../ssh-channel/ssh_a9m3.py) 固定端口 22，本次 TCP 返回 10061。按[持久通道说明 §8](../../docs/04-ssh-persistence.md)走同一主机的 2222，核对既有 `known_hosts` 后用项目客户端密钥登录。`ForceCommand /bin/sh` 从 stdin 读 LF 脚本。机内无 `id`，用 `/proc/self/status` 验证 UID/GID 各列均为 0。无需 USB、修改配置或重启服务。
- `Linux (none) 4.9.337-scel #1 SMP PREEMPT Sat Oct 11 02:54:38 JST 2025 aarch64 GNU/Linux`，页 4096 B，CTR_EL0 报告最小 D-cache 行 64 B。`/usr` 为只读 ext2。`/tmp` 是 nflasha10 的 vfat 挂载，关机后仍可能保留文件。只在 `/tmp/` 下创建独立随机目录，逐文件核验 SHA-256，退出时删除并另开会话确认目录消失。禁止刷分区、修改 `/usr` 或 nflasha8、重启机身。

### AP 映射与样本

本次 `im.elf` PID 522，加载偏移 `B = 0x7f7e5fa000`。每次从进程 maps 重新确定 PID 和 B。以 `B + p_vaddr + (文件偏移 - p_offset)` 换算文件支持的段内地址，按页对齐后对照 maps。以下区间右端不含在内。

| 实机地址 | 权限 | 文件偏移 | 说明 |
|---|---|---|---|
| `7f7e5fa000–7f82f73000` | r-xp | `00000000` | 原 RX |
| `7f82f73000–7f82f83000` | ---p | `04979000` | 段间隔离 |
| `7f82f83000–7f83acd000` | r--p | `04979000` | 原 RW 起始页，GNU_RELRO |
| `7f83acd000–7f842c1000` | rw-p | `054c3000` | 原 RW 可写部分，链接 VA `0x54d3000` |
| `7f842c1000–7f87b6e000` | rw-p | 匿名 | BSS 续页 |
| `7f87b6e000–7f87b7a000` | ---p | `09574000` | 段间隔离 |
| `7f87b7a000–7f87b9a000` | r-xp | `05cc0000` | 新增，VA `0x9580000` |
| `7f87b9a000–7f87baa000` | rw-p | `05ce0000` | 新增，VA `0x95a0000` |
| `7f87baa000–7f87bda000` | r-xp | `05cf0000` | 新增，VA `0x95b0000` |
| `7f87bda000–7f87bea000` | rw-p | `05d20000` | 新增，VA `0x95e0000` |

实机 `/usr/lib/appFw.so` 为 97,714,176 B，SHA-256 `0fe68e79d305cc7b29562a728eb6fbea6d35cff40a894a9f956e48caf46d83e7`。前两个 `PT_LOAD` 与上方原厂表相同，另有四个新增段，六段反算 B 均一致。`e_phoff/e_phnum` 从原厂 `0x40/6` 变为 `0x5cd8000/10`。原 RW 的零填充区为 `[0x7f842c01d0, 0x7f87b6d500)`，起点落在最后一个文件映射页中。

[AP 探针](../../native/pilot/probes/a9m3_appfw_ro.c) 仅接受 PID，核对进程名、设备号、inode、唯一的零偏移 RX 和首个 LOAD。以 `O_RDONLY` 打开进程内存，检查前后基址。完整 64 B ELF 头与机身文件相同，魔数 `7f454c46` 与原厂相同。下列三个 RX 样本在内存、机身文件和原厂镜像中逐字节一致。

| 文件偏移 = 链接 VA | 16 B |
|---|---|
| `0x17be2d0` | `fd7bbfa9fd03009107474294819d80d2` |
| `0x2000000` | `220c01a9207d21940000403960e21539` |
| `0x4000000` | `0100000000000080e533000006020000` |

### 驱动、OSAL 与 CP 单点读取

- 字符设备均为 root、0600。`/dev/pcidma` 240:1、`/dev/mem` 1:1、`/dev/uipc` 251:207，`/proc/devices` 对应 pcidma、mem、uipc。未打开 `/dev/mem`。49 个已加载模块中有 `pcie_if`、`pci_ep_cp`、`pcieatu`、`osal_uipc`、`osal_utm`、`osal_ulogio`、`dma330`。`pcidma_ioctl` 等内核符号没有模块后缀。CP 端点 `0000:01:00.0` 绑定 `pci_ep_cp`，位于 `pcie_i` 控制器 0。
- `im.elf` 映射 `/dev/uipc` 和 `/usr/lib/libosal_uipc.so`。从机身读回该库 43,752 B，与原厂相同，SHA-256 `09ebf5980237fc473077dc844763dcb00cba423f431646e3be7c0ca49ea70ff3`。`.dynsym` 四项均已定义，GLOBAL / DEFAULT。本次库基址 `0x7fb692b000`，`st_value` 分别为 `osal_valloc_msg_wait` `0x67b0`、`osal_set_msg_src` `0x7e20`、`osal_snd_msg` `0x5e60`、`osal_free_msg` `0x6970`。`libi2cuipc.so` 未导出这四项。没有调用发送函数或验证 RPC 应答。
- 机身 `libGetLog.so`、`libsencore.so` 的散列分别与本地原厂相同。IDA 核对 `sen_dma_transfer` 使用 ioctl `0x40185001`、24 B 参数、PCIe 0、DMAC **5**，读方向 0，且原厂路径还会请求 CP 缓存控制。通道 5 有活动业务。参考 `Pilot-a7c2/patch/pilot_cp_mem.c` 使用 DMAC **7**，两者需区分。
- [CP 探针](../../native/pilot/probes/a9m3_cp_ro.c) 默认仅做预检。显式 `--sample` 只接受固定样本。锁定独立 AP 页，确认页帧属于本机 System RAM `[0x400000000,0x500000000)`，检查页帧稳定，缓存维护只覆盖自身缓冲区。`O_RDONLY` 打开设备，等待 `/proc/driver/pcie/0/dma` 的 7 号通道显示 `idle rdy pending=0 NL` 且计数平衡。只提交一次方向 0，失败不重试。实测返回 0，计数 `0,0,0 → 0,1,1`，页内其余 4064 B 哨兵完整。
- 仅验证 CP 总线地址 `[0x128000,0x128020)`。32 B 为 `5409670000d0c4010020000000f0c4010000c501002000000020c5010030c501`，在原厂 `cpapp-b.bin` 中只出现一次，文件偏移 `0x20000`，全文件 SHA-256 `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe`。该签名只证明本次单点对应，不能外推完整地址窗口、其他启动模式、动态数据缓存一致性或写权限。通道状态快照不保证独占，`mlock` 和页帧复查也不等于内核 DMA 固页。禁止把探针当作生产传输后端或循环轮询器。

### 真机测试构建

```powershell
# 沿用上方 Python 和 Zig 缓存，TMP、TEMP、TMPDIR 指向可写构建目录
$out = Join-Path $PWD 'build/pilot-camera'
New-Item -ItemType Directory -Force $out | Out-Null
$env:TMP = $env:TEMP = $env:TMPDIR = $out
$cc = @('-m','ziglang','cc','-std=c11','-Wall','-Wextra','-Werror','-target','aarch64-linux-musl','-static','-Os','-UNDEBUG','-g0','-Isdk','-Inative/pilot')
$src = (Get-ChildItem native/pilot/*.c).FullName
& $py @cc -pthread -DPILOT_TESTING tests/pilot_runtime_test.c @src -o "$out/runtime"
& $py @cc native/pilot/probes/a9m3_appfw_ro.c -o "$out/appfw"
& $py @cc -fno-builtin-memcmp native/pilot/probes/a9m3_cp_ro.c -o "$out/cp"
```

`-UNDEBUG` 保留断言。实机静态 runtime 退出 0，覆盖匿名 `mmap`、`mprotect`、`__builtin___clear_cache` 调用路径、保护故障注入和 pthread 异步回调及关闭等待。所有读写断言操作进程私有 fixture。没有执行改写后的机器码，没有修改运行中应用或 CP。这两个一期探针独立于 `PilotApi`。二期入口和复验见下文。

## 2026-12-12 第二阶段 · 4.00 CP 布局与 Pilot 硬件后端

### 地址依据

[check_cp.py](scripts/check_cp.py) 对同一份原厂字节快照校验 20,872,312 B 和完整 SHA-256 `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe`。文件偏移 `0x20128` 起每隔 12 B 取一对小端 `length, va`，共四组。[回归](../../tests/test_pilot_mem_audit.py) 重放 ARM 启动代码 `0x108398` 到 `0x108728`，在 `0x108768` 记录 `R0..R3` 的映射请求。此处未执行 MMU 启用。IDA 核对 `0x663DD8` 起的 BSS 清零从 `0x14B1418` 开始，前 `0x418` 字节留作启动信息。

下表均用左闭右开区间。`CP 总线地址 = 0x108000 + 文件偏移` 是此机身所采 DRAM 样本的比对坐标。模式 0 的启动映射在以下各段同址。模式 1 的 CODE 从物理 `0xD0220000` 起，RO 和 DATA 仍同址。读到 DRAM 副本不足以确定实际启动模式或正在取指的物理页。API 不接受 XIP 地址。

| 区域 | CP 坐标 | 原厂文件偏移 | 初始映射参数 R3 | API 规则 |
|---|---|---|---|---|
| 启动页 | `[108000,109000)` | `[0,1000)` | `2` | 只开放 `[108000,108398)` |
| CODE | `[128000,CCB8F0)` | `[20000,BC38F0)` | `F` | 扣除下列钩子页 |
| RO | `[CCC000,1373DB8)` | `[BC4000,126BDB8)` | `D` | 扣除旧声音区和启动表页 |
| 初始化 DATA | `[1374000,14AFC78)` | `[126C000,13A7C78)` | `C` | 可读，运行中可变化 |
| 启动信息和 BSS | `[14B1000,1C3D18C)` | 无初始化内容 | `C` | 排除 |

以上数字用十六进制。文件尾 `[13A7C78,13E7C78)` 为 `0x40000` 个零字节，线性换算到 `[14AFC78,14EFC78)`，覆盖间隙、启动信息和部分 BSS。不能据此扩展 DATA。各段最后一页的对齐余量也不开放。

### 排除区

[cp.c](../../native/pilot/a9m3/cp.c) 要求整个请求落入单个开放区，有任意字节触及保留区即返回 `RANGE`。窗口外默认关闭，含 CODE/RO 及 RO/DATA 之间的间隙、全部文件尾填充、BSS、页表 `[1C40000,1C4C000)`、栈、外设和 XIP 别名。

- `[108398,128000)` 包含启动代码与工作区、`a9clut` SLACK `[108F20,109000)`、栈所在页、RW `[10A000,112000)`、RX `[112000,128000)`。依据见 [CP 链接脚本](../../native/a9clut/cp/cp_layout.ld)。
- 保留旧 `a9csnd` `[D006A4,D02724)` 和入口页 `2B7000`。当前[组合构建](../../build_a9m3_combined.py) 已把快门声放在 AP，保留此范围兼容历史镜像，未推定本次机身仍装有旧 CP 钩子。
- 组合固件的 LUT、Gamma、EVF、MMU 等钩子按整页排除，4 KiB 页首为 `245000`、`384000`、`387000`、`38E000`、`482000`、`483000`、`670000`、`7AB000`、`95C000`、`B6E000`、`B70000`、`1151000`。变更固件版本、构建配方或钩子时重新核对。

### 真机逐点记录

每行 32 B。前 11 个样本经 `PilotApi.cp_mem->read`，每点单进程单次 `dir=0`，相邻点至少间隔 2 秒。下表文件偏移和前 8 B 均指原厂。除全零行外，原厂 32 B 序列在镜像中均唯一。

| CP 总线地址 | 文件偏移 | 原厂前 8 B | 相同字节数 |
|---|---|---|---|
| `00108000` | `0` | `04109fe5041081e2` | 32 |
| `00128000` | `20000` | `5409670000d0c401` | 32 |
| `00700000` | `5F8000` | `1290dbf80c0073f7` | 32 |
| `00CCB820` | `BC3820` | `189f64007847c046` | 32 |
| `00CCB8D0` | `BC38D0` | 全零 | 32 |
| `00CCC000` | `BC4000` | `535000003b000200` | 32 |
| `01000000` | `EF8000` | `88bb1302890a0400` | 32 |
| `01373D98` | `126BD98` | `2876957fa4f2fa7f` | 32 |
| `01374000` | `126C000` | `220000ea68f09fe5` | 32 |
| `01400000` | `12F8000` | `ff1fff1fff1fff1f` | 32 |
| `014AFC58` | `13A7C58` | `ffffffffff020514` | **30** |
| `014EFC58` | `13E7C58` | 全零 | 32，独立固定比较 |

`0x014AFC58` 的两字节差异原因未确定，首轮只记录匹配数。末行只在 `PILOT_A9M3_TEST` 的 `--tail-zero` 单独进程中比较，不输出 BSS 内容。公开 API 在该点返回 `RANGE`。全零匹配不具定位能力。多点采样未覆盖每一页，也未证明 CP 动态缓存一致性。

本次 `im.elf` PID 始终为 522，机身 `appFw.so` 哈希同一期。负例及 AP 测试前后 DMAC 7 都是 `0,1,1`。随后 12 次读取各增加一次开始与完成，最终 `idle --- pending=0 NL cnt=0,13,13`，错误计数 0。设备关闭后可能显示 `---`，提交前必须看到 `rdy`。`/tmp/pilot-d26e240a4b8c94b8a9b8` 已删除并经新 SSH 会话确认消失。未写 CP、运行中的 `im.elf` 或系统分区。

### 接入与限制

[头文件](../../native/pilot/pilot_a9m3.h) 和 [Linux 实现](../../native/pilot/a9m3/) 独立于原有 `pilot_fixture_open()`。链接 `ap.c cp.c dma.c uipc.c`，使用 pthread、`dl_iterate_phdr` 与 `libdl`（`dlsym`）。仅在已确认的 ILCE-9M3 4.00 环境使用。发布前由单一所有者打开，关闭前撤表并停止调用，保持 `appFw.so` 已加载。二次打开失败，`pilot_a9m3_close()` 排空异步队列并关闭服务。

```c
/* 默认只读；按需显式开启写门控：PILOT_A9M3_CP_DATA_WRITE / PILOT_A9M3_CP_CODE_WRITE / PILOT_A9M3_CP_WRITE */
const PilotApi *api = pilot_a9m3_open(0);
/* Check api, abi_version, struct_size and feature_flags before use. */
/* Withdraw the table and stop callers before pilot_a9m3_close(). */
```

- AP 接收链接 VA。`dl_iterate_phdr` 收集唯一同名对象的可读 `PT_LOAD`，校验原厂前两段并按 `p_memsz` 保留扩展段和 BSS。读上限 4096 B，patch 上限 64 B。默认关闭 patch。`PILOT_A9M3_AP_PATCH` 仅用于调用方确保线程静止时的本进程操作。成功比较 expected 后才处理差异，按 `/proc/self/maps` 的实际页权限逐页准备，写后清理指令缓存并反向还原权限。恢复失败停用 AP，已复制内容不保证回滚。锁只串行化本 API。
- 静态程序实际枚举自身时没有 `appFw.so`，不置 AP 能力位。测试从机身文件提取 PHDR，注入同一枚举回调，私有匿名页验证两段与六段、各段首尾及跨界、`CONFLICT`、RX 和 RELRO/RW 跨页恢复。未在 `im.elf` 内加载后端或测试实机应用补丁。
- CP 读上限 4096 B。检查独立锁页的 PFN、AP RAM、64 B `dc civac`、两侧哨兵、字符设备 240:1 和 7 号通道状态，单次 ioctl `0x40185001`，返回后要求平衡计数增加一次。超过 3968 B 需要连续两页，缺少连续页时在提交前返回 `SYSTEM`。传输异常返回 `IO` 并停用当前会话的 CP，保留锁页至进程退出，不重试。互斥锁不提供跨进程独占，用户态锁页仍有一期所述限制。
- CP 写、patch 和两个异步入口共用范围校验与 FIFO 异步工作线程。默认 `pilot_a9m3_open(0)` 保持只读：合法物理范围内返回 `DISABLED`，越界/Boot/RO/排除区返回 `RANGE`，非法 NULL/零长度返回 `INVALID_ARGUMENT`。显式传入写标志后启用对应硬件写通路（见下文“物理 CP 读写实现”），同时完全保留 `PILOT_CP_RECORD_KEY` 4 KiB 逻辑记录（`PILOT_A9M3_CP_RECORD`）。

### 二期编译与复验

下列脚本从仓库根执行。当前机身地址取自 `ssh-channel/ssh_a9m3.py` 的 `192.168.3.228`，端口 2222。`--camera-ro` 仅用于自己刚构建的可信诊断程序。脚本校验当前扩展镜像哈希，使用已登记主机密钥和 `~/.ssh/a9m3_ed25519`，通过 LF stdin 与机内 OpenSSL 传输和核验。无机身选项时只核对原厂文件。加 `--camera-ro` 而省略 `--sample` 将只运行零 DMA 的 AP 与负例检查。采样中遇到错误应核对状态和清理结果，勿自动重跑。

```powershell
$py = "$HOME\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
$env:PYTHONPATH = (Resolve-Path '..\a9m3-looks-port\.venv\Lib\site-packages').Path
$env:ZIG_GLOBAL_CACHE_DIR = "$PWD/build/zig-cache"
$env:ZIG_LOCAL_CACHE_DIR = "$PWD/build/zig-local"
$out = "$PWD/build/pilot-phase2"
New-Item -ItemType Directory -Force $out | Out-Null
$env:TMP = $env:TEMP = $env:TMPDIR = $out
$cpimg = '..\unpacked\a9m3_fw\firmware.tar_unpacked\0700_part_image\dev\nflasha8_unpacked\cpapp-b.bin'
$check = 'skills/a9m3-pilot-mem/scripts/check_cp.py'
& $py -B $check $cpimg
if ($LASTEXITCODE) { throw 'CP identity' }
& $py -B -m unittest discover -s tests -p 'test_*.py' -v
if ($LASTEXITCODE) { throw 'regression' }
$src = (Get-ChildItem native/pilot/a9m3/*.c).FullName
& $py -m ziglang cc -std=c11 -Wall -Wextra -Werror -target aarch64-linux-musl -static -Os -UNDEBUG -g0 -Isdk -Inative/pilot -pthread -DPILOT_A9M3_TEST @src native/pilot/probes/a9m3_pilot_ro.c -o "$out/pilot-ro"
if ($LASTEXITCODE) { throw 'build' }
# 单次真机复验，仅在确认机身空闲时运行
& $py -B $check $cpimg --camera-ro "$out/pilot-ro" --sample
```

## 三期：打包发行、真机动态加载与离线 CP UIPC v4

### 打包脚本与发行校验

[build_a9m3_pilot.py](../../build_a9m3_pilot.py) 一键构建到 `build/pilot-dist/`，并逐项校验 ELF 类型、架构、无 `TEXTREL`、无 `DT_RPATH`/`DT_RUNPATH`、导出白名单和原厂 glibc 2.25 符号定义，输出带 SHA-256 的 `manifest.json`：

- `libpilot_a9m3.so`（`ET_DYN`、`EM_AARCH64`、`-fPIC -shared -fvisibility=hidden -Wl,-z,defs,-z,now,-z,relro`）：通过链接器版本脚本仅导出 `pilot_a9m3_open` 与 `pilot_a9m3_close`；`DT_NEEDED` 仅为 `libc.so.6`、`libdl.so.2` 与 `libpthread.so.0`；全部版本化导入均为 `@GLIBC_2.17`（另含可选弱符号 `__gmon_start__`），均已在原厂 4.00 `/lib/libc-2.25.so`、`libpthread-2.25.so`、`libdl-2.25.so` 中核对。
- `pilot-fixture.so`（4 个 `PT_LOAD`，导出 `fixture_value` / `fixture_relro` / `fixture_rw`）与 `pilot-dlopen`（`/lib/ld-linux-aarch64.so.1`）：独立真机动态加载闭环测试套件。
- 三个静态 AArch64 探针：`pilot-ro`、`a9m3_appfw_ro`、`a9m3_cp_ro`（均 `ET_EXEC`，无 `PT_INTERP`/`PT_DYNAMIC`）。
- `a9m3_uipc_v4.o`（`EM_ARM`、`ET_REL`、`thumb-freestanding-eabi`、`cortex_r5`）：独立 CP UIPC v4 帧处理器目标文件（不上传至相机）。

### 真机 `dlopen` 与 I-cache 闭环实测

使用 [check_phase3.py](scripts/check_phase3.py) 在机身 `glibc 2.25` 动态链接器下校验 `/lib/{libc.so.6,libpthread.so.0,libdl.so.2}` 与 `/usr/lib/appFw.so` 哈希，并仅在独立进程中 `dlopen(RTLD_NOW | RTLD_LOCAL)` 加载 `libpilot_a9m3.so` 与 `pilot-fixture.so`（通过诊断标志 `PILOT_A9M3_PRIVATE_FIXTURE | PILOT_A9M3_AP_PATCH`，不接触运行中的 `im.elf`）：

- `dl_iterate_phdr` 在真机 glibc 2.25 下正确枚举 `pilot-fixture.so` 全部 4 个 `PT_LOAD` 及 `PT_GNU_RELRO`；首尾字节可读、跨段返回 `RANGE`。
- **RX 代码段与 I-cache 闭环**：对 `r-xp` 映射中的 `fixture_value()` 读取原指令 `0x52800220`（`mov w0, #17`）→ 冲突预期被拒（`CONFLICT`）→ `memory_patch` 改为 `0x52800540`（`mov w0, #42`）并经 `__builtin___clear_cache` 刷新、恢复 `r-xp` → 实调返回 `42` → 再 `memory_patch` 还原并恢复 `r-xp` → 实调恢复 `17`（`17 → 42 → 17`）。
- **GNU_RELRO 闭环**：对 `r--p` 映射中的 `fixture_relro` 执行 `0x12345678 → 0x89abcdef → 0x12345678` 及冲突检查，每次改写前后 `/proc/self/maps` 权限均为 `r--p`。
- 测试后另开 SSH 会话确认临时目录删除、`im.elf` 仍为 PID 522。

### DATA 尾部 `0x014AFC58` 两字节差异实证

真机经 `check_phase3.py --sample` 执行 1 次静态对照点（`0x00128000`）+ 3 次间隔只读采样（`0x014AFC58`，间隔 3 秒，DMAC 7 计数 `0,13,13 → 0,17,17`，错误 0），三次 DATA 尾部读数完全一致，原厂与实机差异严格落在 `0x014AFC6D` 与 `0x014AFC6E` 两字节（原厂初值 `01 ff`）。结合原厂 `cpapp-b.bin` Thumb 基本块 Unicorn 回放（[test_pilot_data_tail.py](../../tests/test_pilot_data_tail.py)）查明：

- `0x014AFC6D`：基本块 `0x5EC240..0x5EC278` 在 DFS 初始化时以备份项 ID `0x0092001F` 为 `R0`、`0x014AFC6D` 为 `R1` 读取配置，读取失败分支回写 `1`。
- `0x014AFC6E`：基本块 `0xCACF1A..0xCAD0A2` 根据运行状态标志独立锁存 `0` 或 `1`。

结论：两字节差异属于 CP 正常运行态状态变量，进一步确认初始化 DATA 区在运行中可变且不能假设与原厂静态镜像逐字节恒等。

### 物理 CP 读写实现（DATA DMA 写 + CODE UIPC v4 + 异步队列）

在保持 `pilot_a9m3_open(0)` 默认只读和 `PILOT_CP_RECORD_KEY` 4 KiB 记录完全兼容的前提下，已打通 A9M3 物理 CP 内存的完整读写通路：

- **打开标志与能力位**：[pilot_a9m3.h](../../native/pilot/pilot_a9m3.h) 新增 `PILOT_A9M3_CP_DATA_WRITE = 8u`、`PILOT_A9M3_CP_CODE_WRITE = 16u` 与 `PILOT_A9M3_CP_WRITE = 24u`；[pilot.h](../../sdk/pilot.h) 新增 `PILOT_FEATURE_CP_DATA_WRITE = 1u << 9` 与 `PILOT_FEATURE_CP_CODE_WRITE = 1u << 10`（ABI v2 结构体偏移与旧标志位完全不变）。开启任一物理写标志后，同步与异步写入口（`write`/`patch`/`write_async`/`patch_async`）均对对应物理窗口开放。
- **物理 DATA 写（DMAC ch 7）**：[dma.c](../../native/pilot/a9m3/dma.c) 的 `a9m3_dma_write()` 仅允许 `A9_DATA`（`[0x01374000, 0x014AFC78)` 扣排除区），以 `O_RDWR` 打开 `/dev/pcidma`，提交前 `dc civac`、检查锁页 PFN/AP RAM/两侧哨兵及 7 号通道平衡计数，提交 `dir=1`（`src=pa+off, dst=bus`）。[cp.c](../../native/pilot/a9m3/cp.c) 先读旧值，仅对差异连续子区间写 DMA 并逐字节回读校验；全同值直接跳过，回读不符返回 `IO` 并停用当前会话 CP。
- **物理 CODE 写（AP UIPC v4 + CP 硬件处理器）**：
  - AP 侧 [uipc.c](../../native/pilot/a9m3/uipc.c) 经 `dlsym(RTLD_DEFAULT, ...)` 延迟解析 `libosal_uipc.so` 四符号（`osal_valloc_msg_wait`/`osal_set_msg_src`/`osal_snd_msg`/`osal_free_msg`），向 MQ `0x90030001`（源 `0x80020002`）先发 20 B `size=0` 探测帧（要求状态页回 `PTCH` + `BAD_WIDTH=7`），再将最小差异区间 `[first..last)` 按 ≤2048 B 分帧下发，通过 `a9m3_dma_read_status()` 自适应轮询（200 us / 1 ms，上限 1000 ms）状态页 `0x00111FC0` 并在成功后 DMA 回读校验。
  - CP 侧 [pilot_uipc_v4.c](../../native/a9clut/cp/pilot_uipc_v4.c) 集成进 `a9clut_cp.elf`（[cp_layout.ld](../../native/a9clut/cp/cp_layout.ld) 将 `CLUT_RW` 缩至 `0x7FC0`，顶部 64 B 缓存行 `0x00111FC0..0x00112000` 固定为 `.pilot_status`，在 DRAM 与 XIP 启动模式下均为同址映射）。`a9clut_cp_boot_init()` 清零状态页并清理 D-cache；因原厂 `ReceiverTaskFunc @ 0x504E26` 仅将 `msg[0]==5` 分发到 `0x38E2AC`，`a9clut_cp_rpc_dispatch()` 对 `msg[0]==5 && msg[1]==0x7E`（`msg[2]=4, msg[3]=0`，来源 `0x80020002`/`0x90030001` 且非 `0x41F0`）交由 `a9m3_cp_uipc_v4_handle()` 处理，经两遍校验后在 `cpsid i` + `DACR=0xFFFFFFFF` 下原子写入、逐字节回读、执行 `DCCMVAC`/`ICIALLUIS`/`BPIALLIS`、恢复 `DACR`/`CPSR` 并发布 `PTCH` 状态页。
- **异步队列与实机验证（2026-12-18，`90632c7`）**：`write_async` / `patch_async` 对物理 CP 地址和 `PILOT_CP_RECORD_KEY` 统一入队复制输入并由 FIFO 工作线程串行执行，`pilot_a9m3_close()` 排空所有在途任务与回调。离线主机策略测试（[pilot_a9m3_test.c](../../tests/pilot_a9m3_test.c)）、ARMv7-A Unicorn CP 回放（[test_pilot_cp_uipc.py](../../tests/test_pilot_cp_uipc.py)）与双 VM 配对审计（[audit_pilot_record.py](../../tests/audit_pilot_record.py)）全量通过。刷入 `90632c7` 配对的 Cetus OSPI-NOR（`cpapp-b.bin` `build_id = 8317b7e9b1f955c9433fc9f7f2d39459`）、`nflasha8` 与 `nflasha15`（`/usr/lib/libpilot_a9m3.so` SHA-256 `f53e9b15...`）后，真机实测全部通过：
  - `pilot_a9m3_open(0)` 默认只读（`flags=0x20`），写返回 `DISABLED`，访问 `0x00111FC0` 返回 `RANGE`；
  - `PILOT_A9M3_CP_DATA_WRITE` 对 `A9_DATA` `0x01386620` 执行 `CONFLICT` 校验、`patch`（DMAC ch 7 `dir=1`）写入 16 B 回读一致及 `patch_async` 异步恢复全 `00`；
  - `PILOT_A9M3_CP_WRITE` 对保护区返回 `RANGE`，对 `A9_CODE` 尾部填充 `0x00CCB8D0` 完成 20 B `size=0` 探测 + 内联 UIPC v4 帧 + CP DACR 原子写入与清缓存 + `0x00111FC0` 单次轮询 `PTCH/OK` + DMAC 回读一致 + `write_async` 异步恢复全 `00`；
  - 全程 DMAC ch 7 计数 `0,0,0 → 0,21,21`（0 错误），`im.elf`（PID `522`）稳定运行。注意：物理 CODE 写需配合包含 `pilot_uipc_v4.c` 的配对 `cpapp-b.bin`（OSPI-NOR）。

### 三期构建与复验命令

```powershell
# 沿用上文 $py、PYTHONPATH、ZIG_GLOBAL_CACHE_DIR、ZIG_LOCAL_CACHE_DIR、$cpimg
& $py -B build_a9m3_pilot.py
if ($LASTEXITCODE) { throw 'package' }
& $py -B -m unittest discover -s tests -p 'test_*.py' -v
if ($LASTEXITCODE) { throw 'regression' }
# 真机只读与 dlopen + I-cache 闭环复验（加 --sample 附带 1 次静态对照 + 3 次 DATA 尾部只读采样）
& $py -B skills/a9m3-pilot-mem/scripts/check_phase3.py $cpimg --camera-ro build/pilot-dist --sample
```
