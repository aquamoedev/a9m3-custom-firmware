# Sony ILCE-9M3 (fw 4.00) Wave 15：引导遍历、传感器/编码字段与 `5.7K 3:2` 水平 `Lrc` 离线建模

> 范围说明：本报告汇总 Wave 15 并行委托 `dsh-mcp`（`newapi/auto/gpt-6.2-astra` / `high`）完成的 3 项**纯离线只读**静态分析（`W15-A`、`W15-B`、`W15-C`）及辅助核验（`w15d`）：**零相机访问、零 SSH/USB/fastboot 写入、零固件二进制改写、未修改 `unpacked/`**。未跟踪证据 JSON 存于 `tmp/open_gate/w15{a,b,c,d}_*.json`。

---

## 1. 任务 1（`W15-A`）：引导程序 `BK4 0x00fa0080` 预载表遍历检索

- **DSH 会话**：`session-b965eec1-2bce-4a93-a6ed-5892f1ff654f`
- **证据文件**：`tmp/open_gate/w15a_bootloader_preload_walker.json`、`tmp/open_gate/w15d_uc_clipsize_and_bk4_callers.json`
- **结论**：**`PARTIAL_WITH_EXACT_LEADS`**（在 4 个明文 AArch64 引导镜像中均未发现遍历 `0x00fa0080` 或直接读取 `0x00fa0182` 的代码；`MIS.bin` 为外层 `MIS_HEAD` 容器）。
- **关键核实**：
  1. `loader_nor.bin`（load `0xFE049000`）中 `#0x90` 立即数命中（`0xfe04d5ec`、`0xfe04f764`、`0xfe04f908`、`0xfe04fa14`）均为 `adrp` 构造的固定地址 `0xfe060090`，**并非**预载表行步进；`0xfe052a08`/`0xfe052a74`（CPAPP NOR 加载）与 `0xfe05373c`（`fat_mount`）均仅引用诊断字符串，未构成 `flags` 分发证据。
  2. 识别出 `loader_nor.bin` 的 BK4 属性读取函数 **`0xfe056e7c`**（`BK4_GetProperty(w0=key, x1=&out)`，全镜像共 **85 处 `BL` 调用**）：
     - `0xfe0527c0 -> 0xfe0527cc` 读取 **`0x00fa0173`**（Bank 2 `0x803e42000`，即 CP XIP 标志 `*(u8*)0x03e42000`）；
     - `0xfe0581c0` 读取 **`0x00fa0170`**（`0x803e42004`）；
     - `0xfe0532f0 -> 0xfe0532f8` 读取 **`0x00fa007f`**（紧邻 `0x00fa0080` 前一键，用于打印 `BOM_E:Sus Err:%X-%X\n`）；
     - 全量 `movz+movk` 构造的 `0x00fa____` 子键集合为：`0x0006, 0x000a, 0x000b, 0x0033, 0x0034, 0x007f, 0x00a5, 0x016d, 0x016e, 0x0170, 0x0173`。
  3. **`0x00fa0080` 与 `0x00fa0182`** 在 `loader_nor.bin`、`loader_spi.bin`、`mini_ldr.bin`、`DGU.bin` 中均无字面量或 `movz+movk`/`movz+add` 构造（`MIS.bin` 外层为 `MIS_HEAD` 容器，尚未解包分析其内部代码段）。因此 `nflasha8:/DmmCfg.bin` 的冷启动读取动作仍保留为待证项。

---

## 2. 任务 2（`W15-B` + `w15d`）：传感器字段与 `av-cam.bin` `uc_clipSize`

- **DSH 会话**：`session-0dba7163-01b6-4dd9-bfae-182214e30d18`
- **证据文件**：`tmp/open_gate/w15b_sensor_fields_and_class_consumer.json`（注：DSH 第 4 次调用在覆盖写入最终 `verdicts` 字段前失败，文件内保留的是早期占位 verdict 及完整反汇编证据，最终 verdict 见下表）与 `tmp/open_gate/w15d_uc_clipsize_and_bk4_callers.json`。

| 项目 | 结论状态 | 静态指令与表项证据 |
|---|---|---|
| `0x1080d48` `word 0` | **`PARTIAL`** | `0xa14226..0xa14228` 将表指针存入描述符 `+0x24`；`0x3d8a8e..0x3d8ab0` **证实精确 `28 B` 步长**（`base + 28 * idx`）；`0x3d9a14..0x3d9a16`（`ldr r2,[r1]; str r2,[r0]`）原样复制 `word 0` 至输出结构体 `+0`（来自 `[r7, #8]`，是否等价 `0x026f7ae0 + idx*0x170` 及 `2` vs `0` 物理含义未证） |
| `0x1082cc4` `f4` (`+0x08`) | **`UNRESOLVED`** | `0x1321e0..0x1321f8` 从同一指针读取 `+0x08` 与 `+0x16` 半字并乘以缩放系数，但该指针尚未绑定至 `0x1082cc4` |
| `0x1082cc4` `f11` (`+0x16`) | **`PARTIAL`** | `0x131abc..0x131ac4` 索引 `0x1082cc4 + 32 * idx` 并读取无符号半字 `+0x16`；`0x131aca..0x131adc` 计算 `((uint64(f11) * 0x38e38e39) >> 37) * u16(row + 0x1a)`（即 **`floor(f11 / 144) * u16(row + 0x1a)`**）；物理单位未证 |
| `av-cam.bin` `class_id` | **枚举名完全证实（`uc_clipSize`）；下游模式分支 `PARTIAL`** | A9 `0x1978e0` 读取包字节 `+8` 送入 **`0x1989f4`**（跳转表 `0x36e1b0`，范围 `3..42`）生成 **`uc_clipSize`** 诊断名，同时转发 `0x24 B` 完整包至 A9 `0x197df4`（A7 IV `0x190b80`） |

### 2.1 `av-cam.bin` `uc_clipSize` 原厂字符串表铁证（`w15d`）

解码 A9 III `0x1989f4`（跳转表 `0x36e1b0`）与 A7 IV `0x19065c..0x190678`（指针表 `0x314760`，边界 `<= 0x23 [35]`）后，Wave 14 将 `A3-clip` 从 `16 (0x10)` 修正为 **`23 (0x17)`** 得到原厂命名直接印证：

| `uc_clipSize` 数值 | A7 IV (`0x314760`) | A9 III (`0x1989f4` / `0x36e1b0`) | 说明 |
|---:|---|---|---|
| `0` (`0x00`) | `"NONE"` | `"NONE"` | 对应表第 0 行 `(0, 0)` |
| `3` (`0x03`) / `4` (`0x04`) | — | `"8K_17_9"` / `"8K_16_9"` | A9 III 对应 `8192×4320` / `7680×4320` |
| `14` (`0x0e`) | `"4K"` | `"undefined?"` | A7 IV `4096×2160`（A9 III 移至 `21`） |
| **`16` (`0x10`)** | **`"QFHD"`** | **`"undefined?"`** | **A7 IV 为 `QFHD`，但在 A9 III 上为未定义码** |
| `21` (`0x15`) | `"1440"` | `"4K"` | A9 III `4096×2160` |
| **`23` (`0x17`)** | **`"SD"`** | **`"QFHD"`** | **A9 III 为 `QFHD`（与 Wave 14 已修正规格 `target_hex` 完全一致）** |
| `25`..`35` (`0x19`..`0x23`) | — | `"2K"` .. `"480x270"` | A9 III 18 行表第 6–16 行逐一对应 |
| `42` (`0x2a`) | — | `"MAX"` | A9 III 枚举上限 |

（说明：`0x197df4` 之后是否对 `uc_clipSize` 做特定分辨率分支仍未静态闭合。）

---

## 3. 任务 3（`W15-C`）：Track C（`5.7K 3:2`）`og57n_v1` 水平与额外 `Lrc` 偏移建模

- **DSH 会话**：`session-20d15014-c4d2-4906-b31a-f14c77cdb4e6`
- **证据文件**：`tmp/open_gate/w15c_57k32_lrc_horiz_model.json`
- **结论**：**A7 IV `og57n_v1` 缩放几何已闭合；A9 III Track C 完整 3,000 B 瓦片仍未确定**。

### 3.1 A7 IV `og57n_v1` 实测缩放几何

| 参数 | Left | Right | 合并/说明 |
|---|---:|---:|---|
| 缩放输入 `in_x, in_w` | `0, 3548` | `3484, 3548` | 填充并集 `7032×4688`（重叠 `64` 列），有效裁剪 `7008×4672`（每边 `12` 列 / `8` 行） |
| 填充输出 `pout_x, pout_w` | `0, 2912` | `2868, 2912` | 填充并集 `5780×3852`（重叠 `44` 列，接缝每侧 `22` 列） |
| 最终输出 `out_x, out_w` | `0, 2880` | `2880, 2880` | **原生 1:1 `5760×3840`**（每边裁 `10` 列 / `6` 行） |
| `step_h` / `ph_h` (Q12) | `4983 / 1109` | `4983 / 21889` | 居中水平相位公式精确复现 `og57n_v1` 两侧 |
| `step_v` / `ph_v` (Q12) | `4983 / 4209` | `4983 / 4209` | 注：`736` 列重叠属于上游读出头窗口，非缩放输出重叠 |

### 3.2 零残差拟合统计（20 组原厂 + 2 组独立 A7 设计）

独立计划输入（`PLAN_INPUT`）计入分母而不计为预测命中；同时纠正了一项口径：此前 `19/24` 的水平相位计数重复计入了 2 份设计的原厂基线，去重后为 **`17/22` 组匹配**（存在 `5` 组原厂例外）：

| 字段族 | Left（零残差 / 总数） | Right（零残差 / 总数） |
|---|---:|---:|
| Horizontal rectangle / partition | `6 / 23` | `8 / 42` |
| Vertical rectangle / partition | `12 / 13` | `12 / 14` |
| Horizontal intermediate | `5 / 14` | `5 / 15` |
| Scaler extents, horizontal step & phase | `0 / 5` | `0 / 5` |
| Horizontal output family | `0 / 19` | `—` |
| Vertical output family | `19 / 25` | `19 / 25` |
| Output planner（轴向未确立） | `14 / 51` | `14 / 60` |
| **合计（180 字段之外全部额外偏移）** | **`56 / 150`** | **`58 / 161`** |
| 其中请求的水平子集 | **`11 / 60`** | **`13 / 61`** |

### 3.3 A9 III Track C 条件参数参考（非已验证瓦片）

| 假设缩放最终光栅 | `step_h`（`6000` 输入） | `step_v`（`3996 / 4000` 输入） | 若等分拆片 |
|---|---:|---:|---|
| `5760×3840`（原生 1:1） | `4267` | `4262 / 4267` | `2880 + 2880` |
| `6576×4384`（按原厂 `4384/3840` 比例） | `3737` | `3733 / 3737` | `3288 + 3288` |

仅作灵敏度测算：若 A9 采用 `5760×3840` 等分及 A7 的填充/接缝宽度，居中公式给出 `ph_h_L/R = 5607 / 37283`、`ph_v = 8047`（`3996` 行）或 `6611`（`4000` 行）。**均非已验证 A9 相位**；此外原厂 A9 有效读出头并集为 `6018` 列而非 `6000` 列，且剩余 `94`（L）/ `103`（R）处偏移仍为 `PLAN_INPUT` 或 `UNRESOLVED`，因此 Track C 清单保持 `reference only; no reconstructed tile`。

---

## 4. 对受控规格的影响

- 三份声明式规格清单（[specs/](specs/)）与测试套件（[test_open_gate_specs.py](../../tests/test_open_gate_specs.py)）无需改动：`A3-clip` 已在 Wave 14（`1a990c3`）修正为 `23 (0x17, "QFHD")`，且 Track C 已正确标记为参考状态。
- 本次 `docs/` 隐私序列号前缀命中数为 **`0`**。
