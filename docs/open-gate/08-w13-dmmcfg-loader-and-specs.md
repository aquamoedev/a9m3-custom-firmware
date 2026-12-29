# Sony ILCE-9M3 (fw 4.00) Wave 13：`DmmCfg.bin` 启动加载追踪与四层声明式离线规格

> 范围说明：本文档汇总 Wave 13 的两项**纯离线只读**分析任务（均委托 `dsh-mcp` 模型 `newapi/auto/gpt-6.2-astra`、`reasoningEffort: high` 执行）：**零相机访问、零 SSH/USB/fastboot 写入、零固件二进制改写、未触碰 `unpacked/`**。所有 JSON 清单仅描述静态媒体/ISP/缩放器/编码器/MP4 参数映射与数学不变量校验。

---

## 1. 任务 1（`W13-A`）：CP `DmmCfg.bin` 冷启动加载来源追踪

- **证据文件**：`tmp/open_gate/w13a_dmmcfg_boot_loader_trace.json`（未跟踪）
- **DSH 会话**：`session-197493c2-9795-4ac1-8496-f55491a8e697`
- **扫描规模**：`2,441` 个文件 / `3,269,036,906 B`（跳过 `2` 个数据库文件，`errors = []`）
- **最终结论**：**`UNRESOLVED_WITH_EXACT_LEADS`**（已确认固件包内仅 `nflasha8` 存在 CP 副本且 OSPI-NOR 分区表无 DMM 槽位，但尚未静态定位向 BK4 键 `0x00fa0182` 写入数据的冷启动生产者）。

### 1.1 全量命中摘要（排除 32 字节通用零填充前缀 `CP_prefix32`）

| 匹配项 | 固件包内命中文件数 | 关键命中位置与说明 |
|---|---:|---|
| `CP_exact`（`47,900 B`，SHA-256 `d97184e00d5ad247...`） | `2` | 仅 `0700_part_image/dev/nflasha8` 与 `0700_part_image/dev/nflasha8_unpacked/DmmCfg.bin`（`cpImg.dat` 中无原样副本） |
| `profile`（`for ilc16g16g-ipsxcp     2024/11/08 13:17:36`） | `2` | 与 `CP_exact` 完全重合，仅 `nflasha8` 及其解包 `DmmCfg.bin` |
| `AP_exact`（`65,964 B`，SHA-256 `776e31835641b467...`） | `1` | 仅 `0800_appli/setting/DmmCfg.bin` |
| `DmmCfg` 字符串 | `23` | 12 份 `0110_backup/SYSIPSX-DSLR/OS/CX89600_*.bin` / `CX89601_*.bin`（含 `\DmmCfg.bin`）；`nflasha3`/`nflasha7` 的 `sbin/initrc/insmod_drv2`（仅挂载 AP `/setting/DmmCfg.bin`）；`nflasha5` 内 4 个快照段（`0x4089f9000.dat`、`0x41cdf0000.dat`、`0x41e0e4000.dat`、`0x42296a000.dat`）；`0801_appli_sum/appli.sum` |
| `DmmConfig` 字符串 | `14` | `nflasha15`（`kmod/dmm.ko`、`lib/libIMDB.so` 回退路径 `/usr/share/dmm/DmmConfig.bin`）、`nflasha3`/`nflasha7` `insmod_drv2`、`nflasha5` 快照段 |
| BK4 键/立即数对候选 | `1` | 仅 `0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin` 消费端 |

本地历史备份扫描（`backup_candidates`）中，所有命中 `CP_exact` + `profile` 的镜像均为 `nflasha8` 分区备份/暂存镜像（如 `output/live-backup/nflasha8_live.bin`、`output/pre-clut-backup/nflasha8_pre.bin`、`a9m3-unbrick/backups/nflasha8*.bin`），未在非 `nflasha8` 分区或 `build/fastboot-nor/` 产物中发现第二份原样 CP `DmmCfg.bin`。

### 1.2 OSPI-NOR 布局清单（`0750_nor_loader/loader_nor.tar_unpacked/pformat_config.txt`）

Cetus 64 MiB OSPI-NOR 引导清单仅定义了以下 6 个文件槽位，**无 `DmmCfg.bin` 槽位**（512 B 扇区单位，`[0, 0x200000)` 为受保护引导区，`cpapp-b.bin` 自 `0x200000` 起按 `bswap16` 存放）：

| `path` | `start` (扇区) | 字节偏移 | `size` (扇区) | `load` 地址 | `ldrinfo` / 标记 |
|---|---:|---|---:|---|---|
| `DGU.bin` | `4` | `0x00000800` | `64` | `0xFE040800` | `ldrinfo=0, enc=1` |
| `LdrBkup.bin` | `68` | `0x00008800` | `4` | `0xFE048800` | `ldrinfo=2, enc=1` |
| `loader_nor.bin` | `72` | `0x00009000` | `200` | `0xFE049000` | `enc=1` |
| `MIS.bin` | `512` | `0x00040000` | `256` | `0xFE080000` | `ldrinfo=1, ddr=1` |
| `pcie_phy_fw.bin` | `768` | `0x00060000` | `0`（动态） | `0xFE0A0000` | `ldrinfo=4, ddr=1` |
| `cpapp-b.bin` | `4096` | `0x00200000` | `0`（动态） | `0x00108000` | `ldrinfo=3, ddr=1` |

### 1.3 未闭合点与后续所需证据

- AP 侧 `initrd` 中的 `insmod_drv2` 加载 `/setting/DmmCfg.bin`（回退 `/setting/DmmConfig.bin`），并加载 `backup.ko Backup_load=0` 与 `osal_ulogio.ko ... ulogio_cp_filterfile=/cp/filter.bin`，未出现 `/cp/DmmCfg.bin`。
- 静态扫描未覆盖外层压缩/加密容器的运行时解压态，且单一文件名/数据块匹配或消费端引用不足以证明冷启动写入链。后续需定位初始化 BK4 `0x00fa0182` 的早期引导/固件写入端，并在取得完整认证 OSPI-NOR 读回后双向字节序核查是否存在第二份副本。

---

## 2. 任务 2（`W13-B`）：四层声明式离线规格与只读自检套件

- **DSH 会话**：`session-eca8738c-ea56-4149-8288-2eccab730609`（`status: completed`）
- **设计原则**：纯 Python 标准库、确定性 JSON 输出（无任何二进制写入/刷写逻辑）、对 `unpacked/` 与 `a7iv-open-gate-test/` 严格只读、在内存中重建 3,000 B `Lrc` 记录并校验哈希。

### 2.1 新增受控文件清单

| 文件路径 | 大小 (Bytes) | SHA-256 前缀 | 用途 |
|---|---:|---|---|
| [generate_open_gate_specs.py](../../tools/generate_open_gate_specs.py) | 17,506 | `3bf30212f09168cf` | 确定性四层规格生成器（`--out-dir` 默认 `docs/open-gate/specs`） |
| [a9m3_400_4k32_col7_spec.json](specs/a9m3_400_4k32_col7_spec.json) | 128,527 | `76083655cb207d7c` | **Track A**：4K 3:2 (`3840×2560`), `col 7` (`0x5002`, `6000×3996`, `zaf_h=96`) |
| [a9m3_400_4k32_col3_spec.json](specs/a9m3_400_4k32_col3_spec.json) | 128,799 | `a269daa82590f763` | **Track B**：4K 3:2 (`3840×2560`), `col 3` (`0xa301`, `6000×4000`, `zaf_h=114`) + `diff_vs_col7` |
| [a9m3_400_57k32_reference_spec.json](specs/a9m3_400_57k32_reference_spec.json) | 74,743 | `6b2e7de63b4e1b96` | **Track C（仅参考）**：5.7K 3:2 (`5760×3840`) HEVC 300M M=1 与 6K (`6000×4000`) 余量说明 |
| [test_open_gate_specs.py](../../tests/test_open_gate_specs.py) | 12,519 | `30c0628406a524d1` | 纯标准库 `unittest` 只读验收与不变量测试套件 |

### 2.2 三条轨道条目计数与共存核对

| 清单 | Layer A (`sensor + Lrc`) | Layer B (`DmmCfg + DFE`) | Layer C (`av-cam + libmpr + S-I`) | Layer D (`AF + VDF`) | Custom-LUT 静态冲突 / CP 区间数 |
|---|---:|---:|---:|---:|---:|
| Track A · `3840×2560`, `col 7` (`0x5002`) | `384` (`24 + 180×2`) | `10` | `153` (`101 + 10 + 12 + 15×2`) | `4` | **`0 / 31`** |
| Track B · `3840×2560`, `col 3` (`0xa301`) | `384` (`24 + 180×2`) | `10` | `153` (`101 + 10 + 12 + 15×2`) | `4` | **`0 / 31`** |
| Track C · `5760×3840`（仅参考） | `0`（不声称瓦片重建） | `10` | `318` (`296 + 10 + 12`) | `4` | **`0 / 5`** |

> Custom-LUT 静态对照区间取自 [solid-mmu-baseline.md](../solid-mmu-baseline.md) 的 6 段 CP 区间：`0x108f20` (`224 B`)、`0x10a000` (`24,576 B`)、`0x110000` (`98,304 B`)、`0x670aac` (`4 B`)、`0x670ac0` (`4 B`)、`0x115114c` (`4 B`)；同时保留 Wave 9 在 FAT 暂存 `/cp/cpapp-b.bin` 上的 `0 / 13` 核心表区历史记录（不等同于活跃 OSPI-NOR 对比）。

### 2.3 `Lrc` (`0xdfbde0` / `0xdfc998`, 3,000 B L/R) 几何参数与哈希

每个瓦片完整建模 **180/180** 字段（`179×u16 + 1×u32 [+0x78c ph_v] = 362 B` 覆盖字节），`diff_vs_col7` 列出 13 项差异键（`column, raw_h, pad_h, act_h, raw_to_pad_y, pad_y, step_v, ph_v, zaf_h, 0x2a0, 0x310, 0x318, 0x300`）：

| 参数 | 原厂 `0x820/0x8c0` (`col 9`) | Track A (`col 7 / 0x5002`) | Track B (`col 3 / 0xa301`) |
|---|---:|---:|---:|
| `act_h` / `pad_h` / `raw_h` | `3372` / `3396` / `3440` | `3996` / `4024` / `4078` | `4000` / `4028` / `4080` |
| `S1_vsum` / `ebd` / `zaf_h` | `3456` / `4` / `96` | `4104` / `4` / `96` | `4104` / `4` / `114` |
| `pad_y` (`raw_to_pad_y`) / `top,bot` | `44` / `12,12` | `54` / `14,14` | `52` / `14,14` |
| `S5` / `S6` / `v_crop` (`+0x95e`) | `6` / `0` / `330` | `12` / `6` / `18` | `12` / `6` / `18` |
| `out_h` / `pout_h` / `align8` | `2466` / `2482` / `1704` | `2466` / `2482` / `2016` | `2466` / `2482` / `2016` |
| `step_v` (`+0x784`) / `ph_v` (`+0x78c`) | `5601` / `+4919` | `6637` / `+5905` | `6644` / `+5414` |
| `+0x2a0` / `+0x310` / `+0x318` / `+0x300` | `3551` / `100` / `144` / `3540` | `4199` / `100` / `154` / `4178` | `4217` / `118` / `170` / `4198` |
| 变更字节数 (`L` / `R`) | `0` / `0` | `323` / `323` | `332` / `332` |
| `L` 瓦片 SHA-256 (`0xdfbde0`) | `69ca9e2cc608794c...83c09559` | `db6ba30baba215ce...6a5f7336` | `39c613d372608ede...010bdc48` |
| `R` 瓦片 SHA-256 (`0xdfc998`) | `fa655bd3a3780bc7...eff8b44de` | `5be993ee8fa83e6e...5302328` | `1ecc749d56e5d36e...3b1497c7` |

（完整 64 位 SHA-256 均记录于对应 JSON 清单的 `layers.A.tiles.{L,R}.{stock_sha256,lrc_reconstructed_sha256}` 字段中。）

### 2.4 Layer B / Layer C 关键说明与注意事项

1. **`DmmCfg.bin` `group 0xa5`（父池 `0x2ac = 56,623,104 B`，单子槽上限 `28,311,552 B`，终止项 `0x9010`，`0x8de0` 位于组外已排除）**：
   - 原厂双子槽 `0x8fe8` / `0x8ffc`（`key 0x57f`，尺寸字段 `0x8ff4` / `0x9008`）各 `24,676,096 B`（`0x01788700`）。
   - 规格中采用候选下界公式 `6144 × 4104 + 3072 × zaf_h`（明确标注并非原厂分配公式）：Track A 为 **`25,509,888 B`**（`0x01854000`），Track B 为 **`25,565,184 B`**（`0x01861800`）；均低于 `28,311,552 B` 上限。无开销 4,000 行 raw pitch 上界由 `6,169 B/row` 提升至 `7,077 B/row`。
   - 输出池 `0x2d9 -> 0x3f1` 原生 `13,271,040 B`（容纳 `3840×2560` 平面 `12,288,000 B`）；`0x43f -> 0x580` 原生 `53,084,160 B`（`5.7K` 平面 `27,648,000 B`、`6K` 平面 `30,000,000 B`）。
2. **Seg 1 XIP `DFE` 参数点（`0x327ab2`，文件偏移 `0x21fab2`）**：
   - 原厂 Thumb 指令字节 `6021`（`movs r1, #0x60`，`96`）。Track A 保持 `6021` 不变；Track B 声明目标 `7221`（`movs r1, #0x72`，`114`），并注明描述符元组 `zaf_h` 与 builder `r1` 参数为独立输入，单改调用参数不代表已验证 `DFE` 运行时行为。
3. **`av-cam.bin` `A3-clip`（`0x390524`，VA `0xffffffc001390524`，较 A7 IV `0x381b04` 偏移 `+0xEA20`）特别提示**：
   - 原厂第 1 行为 `8192×4320 -> class_id = 3`（`00200000e010000003000000`）；A9 III 原厂第 5 行（`0x390564`，`3840×2160`）为 **`class_id = 23`（`0x17`）**（记录于 `layers.C.class_id = 23`）。
   - 当前 JSON 条目 `target_hex` 原样保留 A7 IV 参考设计的替换码 `16`（`0x10`，如 `000f0000000a000010000000` / `80160000000f000010000000`）。**在任何未来实机测试前，需先核实 A9 III `0x1973B0 -> 0x197464` 查表消费端期望 `0x17 (23)` 还是 `0x10 (16)`。**
4. **XAVC S-I 参考扩展**：15 组 4K XAVC S-I `A1/A2` 对（23.98p / 29.97p / 25p 各 5 组）保留为只读参考扩展，未混入基础 `ogfile2560_hs_s_v2` 101 项。
5. **Track C (`5.7K 3:2`) 未闭合项**：`step_v = 4267`、`pad_h = 4020`（`pout_h = 3852 -> ph_v = +14803`；`pout_h = 3856 -> ph_v = +6269`）；但在 180 个已建模字段之外，`og57n_v1` 仍有 **`150`（L）/ `161`（R）** 处未建模差异（其中水平偏移子集 **`60`（L）/ `61`（R）** 处），故 Track C 明确标注为 `reference only; no reconstructed tile`。

---

## 3. 独立只读自检测试结果

在 `a9m3-custom-firmware` 根目录执行：

```powershell
& 'C:\Users\Hanly\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe' -B -m unittest tests/test_open_gate_specs.py -v
```

结果：**`Ran 8 tests in 0.401s — OK (skipped=1)`**（`7 passed, 0 failed, 0 errors, 1 skipped`）：

| 用例 | 状态 | 校验内容 |
|---|---|---|
| `test_schema_and_scope` | `ok` | 三份 JSON 结构完整、6 项 `assumptions_and_hw_checks` 齐全、隐私序列号前缀零出现 |
| `test_reproducible_text_only` | `ok` | 在临时目录重跑生成器，输出与已提交 JSON 逐字节一致 |
| `test_original_identities_and_every_declared_stock_byte` | `ok` | 4 个原厂 `fw 4.00` 二进制 SHA-256 校验 + 全部轨道每一条 `stock_hex` 逐字节核对 |
| `test_lrc_reconstruction_geometry_and_twelve_invariants` | `ok` | 12 项 `ZAF+PIX` 与 `align8` 不变量、Q12 非负相位、水平不变性、L/R 垂直对称、负相位回归（`4000->2466`: `pad_h=4020 -> -10970 < 0`，`pad_h=4028 -> +5414 >= 0`） |
| `test_sensor_donors_and_memory` | `ok` | `S1` 行和 `6144`、`S10` 行和 `3072`、`2 × target_0x57f <= 56,623,104` |
| `test_av_mux_and_reference_extensions` | `ok` | `av-cam.bin` 101/296 项、`libmpr.so` 10 处站点（`w5/w6/w0`）+ 12 行 `g_videoParamCombE`、15 组 XAVC S-I 参考项 |
| `test_coexistence` | `ok` | `0/31`（Track A/B）与 `0/5`（Track C）静态零冲突 |
| `test_actual_combined_image` | `skipped` | 本地无可选 `output/a9m3-combined/cp/cpapp-b.bin` 组合镜像，按预期跳过 |

隐私检查：`docs/` 目录（含 3 份 JSON 规格清单与本报告）中 Sigma 镜头序列号前缀命中数为 **`0`**（生成器与测试脚本中仅包含防泄露断言字面量）。

---

## 4. 尚未关闭的硬件前提与待验证项

所有三份 JSON 清单的 `assumptions_and_hw_checks` 均显式保留以下 6 项硬件门禁（外加 `A3-clip` `0x10` vs `0x17` 与实时 CP 通道缺口）：

1. 确认实际传感器水平输出宽度 `6018` vs `6000` 及保留水平瓦片划分；
2. 确认各模式下 `0x1080d48` `word 0` 语义；
3. 修改前确认 `0x1082cc4` `f4/f11` 语义；
4. 确认 `DmmCfg.bin` `0x580` 单位槽位标识；
5. 独立核验活跃 Cetus OSPI-NOR 中 `cpapp-b.bin` 哈希（区别于 FAT 暂存 `/cp/cpapp-b.bin`）；
6. 闭合冷启动 BK4 `0x00fa0182` 加载写入端（`W13-A` 当前结论：`UNRESOLVED_WITH_EXACT_LEADS`）。
7. **补充（Layer C）**：确认 `av-cam.bin` `A3-clip`（`0x390524`）目标 `class_id` 应采用 A9 III 原厂 UHD 的 `0x17 (23)` 而非 A7 IV 的 `0x10 (16)`。
8. **补充（通道前提）**：当前工作区尚无经验证的通用实机 CP 内存只读/临时测试通道（机内旧 `/tmp/cpread` 存在 `x1/x2` 参数反接 ABI 缺陷，严禁调用）。
