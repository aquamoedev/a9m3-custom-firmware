# Sony ILCE-9M3 (fw 4.00) 实机 SSH 标准只读验证记录

> 范围说明：本记录仅通过标准 SSH (`192.168.3.228:2222`, ED25519 密钥认证) 执行 Linux 标准只读命令（`/proc/cmdline`、`/proc/mounts`、`/proc/iomem`、`dmesg`、`cat` 流式 SHA-256 校验），**零设备写入、零底层内存探测**。原始快照存于 `tmp/open_gate/w9_live_ssh_readonly_check.json`（未跟踪）。

## 1. 运行环境与分区挂载

- **内核**：`Linux (none) 4.9.337-scel #1 SMP PREEMPT Sat Oct 11 02:54:38 JST 2025 aarch64 GNU/Linux`
- **引导状态**：`upm_bootmode = NORM`，`uptime = 2456.92 s`，无残留后台读取进程。
- **关键分区**：
  - `/dev/nflasha3 -> /system` (`vfat rw`)：存放 `av-cam.bin`
  - `/dev/nflasha8 -> /cp` (`vfat rw`)：存放 `DmmCfg.bin`、`cpapp-b.bin`、`tomco.txt` 等（注：实际运行中的 CP 程序自 Cetus OSPI-NOR `0x00200000` 加载）
  - `/dev/nflasha2 -> /setting` (`vfat rw`)：存放 AP 侧 `DmmCfg.bin` (`65,964 B`)
  - `/dev/nflasha15 -> /usr` (`ext2 ro`)：存放 `lib/libmpr.so`、`lib/appFw.so`
  - `/dev/nflasha7 -> /` (`ext2 ro`)：根文件系统

## 2. 关键固件文件逐字节 SHA-256 核对（vs 离线 fw `4.00`）

| 机内路径 | 大小 (Bytes) | SHA-256 前缀 | 与离线原厂 `4.00` 一致性 |
|---|---:|---|---|
| `/cp/DmmCfg.bin` | 47,900 | `d97184e00d5ad247` | **逐字节一致 (`True`)** |
| `/usr/lib/libmpr.so` | 3,528,696 | `b06e09a6bccb70e5` | **逐字节一致 (`True`)** |
| `/system/av-cam.bin` | 13,342,472 | `a0b15e2573eff03e` | **逐字节一致 (`True`)** |
| `/cp/cpapp-b.bin` | 20,872,312 | `32d4395e125b4219` | Custom-LUT 变体（共 1,452 处 / 23,662 B 差异），**13/13 个 Open Gate 核心表区零冲突** |
| `/usr/lib/appFw.so` | 97,714,176 | — | Custom-LUT 变体（较原厂 `97,216,960 B` 多 `497,216 B`） |
| `/setting/DmmCfg.bin` | 65,964 | `776e31835641b467` | AP 侧配置（独立于 CP `47,900 B` 副本） |

> `/cp/cpapp-b.bin` 零冲突核对覆盖全部 13 处 Open Gate 表区：`VDF_enum (0x1fb678)`、`Lrc_8c0_L/R (0xdfbde0 / 0xdfc998)`、`S4 (0x1017d60)`、`ID_list (0x10807bc)`、`S2 (0x1080884)`、`Timing (0x10816d0)`、`T_32B (0x1082cc4)`、`AF_rects (0x115d44c)`、`S1/S10/S7/S8/0x117b434 (0x1179ebc..0x117b4a0)`、`S0_mat1/2 (0x13acd7c / 0x13add84)`、`S0_colmap (0x13aec8c)`。

## 3. 实机 `dmesg` / `/proc/cmdline` / `/cp/tomco.txt` 物理映射核实

1. **`av-cam.bin` (`LIRO`) 实机加载地址 100% 证实**：
   - `/proc/cmdline`：`memrsv=0x01000000@0x401000000:ex`（`16 MiB` 可执行保留区，`0x401000000..0x402000000`）。
   - `dmesg`（`3.114937..3.115905 s`）：
     - `LIRO (liro) rev: IPSX64`
     - **`Param:adrs=401000000, debug=0, delay=0`**
     - **`entry point:ffffffc001000000`**，`limit ffffffc001fffff8`
     - `bss ffffffc001458059 + 0x7606e5`，`ram ffffffc001bcdde0 + 0x0eb928`，`tail ffffffc001da5200`
     - API 支持列表：`OSAL`、`Backup 2`
   - 全部 `A0..A4` 编码表（`0x390524+`）均位于文件加载段内（远低于 `.bss` 起点 `0x458059`）。
2. **BK4 `0x00fa0182` 双 Bank 地址与实机内存保留区精确吻合**：
   - **Bank 1 (`0x4110c4000`)**：`/proc/cmdline` 显示 `memrsv=0x09E00000@0x410200000:uc`（`158 MiB`）内含 `wbimem=0x00BA0000@0x410524000`，其尾地址 **`0x410524000 + 0x00BA0000 = 0x4110c4000`** 精确对齐。
   - **Bank 2 (`0x809a08e00 -> CP VA 0x09a08e00`)**：实机 `/cp/tomco.txt` 显示 `memcfg=0x07000000@0x09000000:uc`（`112 MiB`，`0x09000000..0x10000000`），完整包含 `0x09a08e00`。总 TOMCO 配置为 `4 + 112 + 1496 + 1024 + 192 = 2,828 MiB`。
   - AP 媒体大池：`/proc/cmdline` `memrsv=0xCEA00000@0x431600000:uc`（`3,306 MiB`）。

## 4. 尚未通过标准日志直接观测的项

受限于纯标准 Linux 只读日志边界（未执行底层运行时内存读取），以下 4 项仍停留在离线/静态阶段：
- `*(u8*)0x03e42000` 运行时实时字节值（离线基线 `solid-mmu-baseline.md` 与 `probe_cetus_nor_cpapp.py` 已确认设备为 Cetus OSPI-NOR XIP 启动）；
- `0x1b3ca34`（`dmm_module_GetConfigData` 实时解析指针值）；
- 视频档位实时激活的 `ImagerDriveMode`；
- `col 3 (0xa301)` vs `col 7 (0x5002)` 在 `DFE zaf_h=96` 下的实际硬件行为与 `key 0x57f` 实时分配请求。
