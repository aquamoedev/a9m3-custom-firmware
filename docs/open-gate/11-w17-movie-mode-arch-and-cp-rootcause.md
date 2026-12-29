# Sony ILCE-9M3 (fw 4.00) Wave 17：视频挡 Open Gate 录制规格架构与 CP 根因/共存闭环

> 范围说明：本报告基于已合并最新 `master`（`a9bc954`，含 `PilotApi` 物理 CP DATA/CODE 读写与 `exp/lens-unlock`）的 `exp/open-gate` 分支，汇总通过 `dsh-mcp`（`magpie-responses/magpie-2/gpt-6.3-astra`、`reasoningEffort: high`）完成的两项**纯离线只读**研究（`W17-A`、`W17-B`）。**零相机访问、零 SSH/USB 写入、零固件改写、未修改 `unpacked/`**。完整未跟踪证据位于 `tmp/open_gate/w17a_movie_mode_opengate_spec_arch.json`（`538,109 B`）与 `tmp/open_gate/w17b_cp_rootcause_and_coexistence.json`（`322,942 B`）。

---

## 1. 视频挡提供 Open Gate 录制规格：Option 1 vs Option 2 架构结论（`W17-A`）

### 1.1 推荐方案：**Option 2（Movie 模式独立 Open Gate 规格选择器 + 会话级条件分发）**

| 维度 | Option 1：原厂 `File Format` / `Record Setting` 新增枚举 | **Option 2：Movie 模式专属 Open Gate 规格选择器（推荐一期）** |
|---|---|---|
| 菜单形态 | 新增 `XAVC HS 4K 3:2` / `XAVC S 4K 3:2` 枚举 | 沿用原厂 `文件格式 / 帧速率 / 记录设置`，新增 `Open Gate 录制规格：关闭 (3840×2160) / 4K 3:2 (3840×2560)` |
| `libmpr.so` 组合表 | 需突破 **9 处硬编码 `cmp ..., #11`**、表尾相邻 `fmt / WAVE` 数据及反向映射表 | **零扩表**：保留原厂全部 12 行（ID `0, 2, 5, 7` 及可选 `9`） |
| `appFw.so` 校验与 Backup | 需同步改 `0x2CA35C0`（`cmp w0, #7`）、Backup ID `0x202..0x232` / `0x176D` 及 MR 迁移，风险高 | 复用现有叠加菜单框架（`0x1930A98` / `0x223EB14` 路线），独立保存 OG 状态，不破坏原厂 Backup/MR |
| 原厂 16:9 4K 保留 | 改造面大 | **默认 OFF 走 100% 原厂路径** |
| 跨处理器同步要求 | AP + MPR + AV + CP + DMM | 同为四域协同，但无需向全链路注入新格式枚举 |

### 1.2 AP / `libmpr.so` / `av-cam.bin` 精确静态坐标

1. **`libmpr.so`（`_ZN3mpr16g_videoParamCombE @ 0x2CE3D8`，12 × 24 B，GOT `0x2FCA60`）**：
   - 确认 9 处硬编码上界 `cmp w*, #11`（`GetVideoCodec 0xD19AC`、`GetGopStructure 0xD1A6C`、`GetVideoResolution 0xD1B2C`、`GetVideoAspect 0xD1BDC`、`GetColorFormat 0xD1C8C`、`GetVideoBitDepth 0xD1D50`、`GetChromaFormat 0xD205C`、`GetVideoBitLen 0xD2124`、`XavcsMovieWriter::ConvertVPCToLevel 0x115414`），以及 6 处 GOT 直接引用。
   - **3 个高价值会话级条件分发候选点**（保持原厂 12 行表不变，OFF 走原厂高度，ON 仅对绑定 OG 会话的 4K 组合返回 `2560`）：
     - `SetEncOpenParam`（`0xD2260`）：高度写入 **`0xD2394`**（`strh w0, [x19, #0x6a]`）；
     - `SetEncOpenParam2`（`0xD24CC`）：高度写入 **`0xD2604`**（`strh w0, [x19, #0x6a]`）；
     - MP4 轨道构造 `0x21FCB8`（跳转表 `0x2D6548`，由 `0x115160` / `0x11CBA0` 调用）：所有分支最终汇合于 **`0x21FD80`**（`strh w5, [x0, #0x40]`）。
2. **`av-cam.bin`（`VA = 0xFFFFFFC001000000 + file_off`）**：
   - 核心调用链：`0x21B8A4 -> 0x21C2AC -> 0x2233C8`（A1 查找）/ `0x2236B4`（A2 查找）/ `0x21B30C`（A0 Unit 选择）。
   - **A1 描述符表**：基址 `0x39268C`，步长 `0x90`，**共 689 行**（`0x22360C: cmp x0, #0x2B1`；**0 个全零空闲行、0 个原厂 `3840×2560` 行**），与 A2 Bank 1（`0x3AAA1C`, 373 行）+ Bank 2（`0x3C201C`, 316 行，步长 `0x100`）1:1 匹配。`0x223574..0x223580` 明确校验请求高度等于 `A1[+0x80]`，故单改 MPR 高度必触发查找失败。
   - **像素阈值硬约束**：`0x21B3BC` 处存在 **`0x870000`（`8,847,360` 像素）** 阈值，而 `3840×2560 = 9,830,400` 像素已超过该阈值，因此双模式分发必须同步处理 **A0 Unit（`0x3925EC`）与 A3 Clip（`0x390510`, `0x1973A0`）**。
   - **49 行目标描述符原厂逐字节核验**（引用交叉核对 `col7`、`ogfile2560_hs_s_a9m3_v3.json`、`ogfilesi2560_a9m3_v2.json`）：`29` 行 HS/S `23.98p/25p` + **`14` 行 `29.97p`**（48 处修改点：14 A1 + 34 A2）+ **`6` 行 XAVC S-I**（24 处修改点：6 A1 + 18 A2），原厂字节 `101/101`、`155/155`、`25/25`、MP4 Guard `8/8` 及 A1→A2 `49/49` 全部零遗漏匹配。
   - **双模式 AV 策略**：保持原厂 689 行 A1 与 A2 不变，OG 开启时用原厂 `2160` 参数匹配 49 行白名单，再为当前录像会话建立隔离的 A1/A2/A0/A3 副本并在停录与封装完成后释放恢复。
3. **`appFw.so` 入口与 Backup ID**：
   - AP→MPR 提交入口：`appFw` **`0x3368A4C`** 与 **`0x3368BF8`** → PLT `0x17BE120` → `libmpr` `0xF20EC`（`mpr::SetMovieRecParam`）。
   - 参数转换锚点：`convert_movie_file_format`（`0x2CA41EC`）、`determine_movie_rec_frame_rate`（`0x2CA364C`，`0x2CA35C0` 存在 `cmp w0, #7`）、`get_file_format`（`0x2DC73D8`）、`mpr_SetMovieRecParam_in_t_builder`（`0x303CB40`）、`convert2MovieMainParams`（`0x3361560`）。
   - Backup 名称表（`0x4FB8810`）：File Format `0x202`、MR `0x203`、帧率 `0x206/0x208/0x20C`、记录设置 `0x216/0x21C/0x21E/0x22E/0x230/0x232`、当前值 `0x176D`（注：未发现独立的 HS 4K 30p/25p Record Setting Backup ID，AP 层选择路径仍待核实）。
   - **仓库构建基线提示**：[build_a9m3_combined.py](../../build_a9m3_combined.py#L12)（及 L1289 `"lens_unlock": False`）目前仍未将 `build_a9m3_lens_unlock.py` 纳入联合打包脚本，后续整合需统一所有权清单。

---

## 2. CP 管线根因剖析与合并后 `master` 共存审计（`W17-B`）

### 2.1 PD 布局表（`0x27d630`）与 `S4.h3` 核实

`0x27d630`（4 处直接调用点：`0x7d0b0a`、`0x7d0b5a`、`0x7d0bc6`、`0x7da752`）按模式 ID 与输入 `+8/+9/+0xa` 分派 688 B 布局：

| 模式 | `+0xa == 0` | `+0xa != 0` | 主布局前三组高度 |
|---|---|---|---|
| `0x820 / 0x8c0` | `0xe15710` | `0xe159c0` | `96 / 94 / 94` |
| `0x5002` | `0xe17cb0` | `0xe17f60` | `114 / 112 / 112` |
| `0xa301 / 0xa000` | `0xe19230` | `NULL` | `114 / 112 / 112` |

- **重启根因缩小**：上游 `fhpd` 完整移植了 `0x5002` 布局并成功进入 REC 且 AF 可工作，其两张布局与 `ogsq`（仅改 37 半字、进 Movie 重启）分别相差 **`66` 与 `44` 个半字**；说明 `114/112` 本身不是进 Movie 重启的充分条件，而 `ogsqspd` 恢复原厂布局后待机稳住但 REC 重启，证明待机与 REC 存在独立检查。
- **`S4.h3` 维持 `22`（`0x16`）**：`0x9e5b12` 读取 `[r0, #0xa]` 后直接写入 `[r4, #0x9c]` 与 `[sl, #0x16]`；原厂 `0xa000/0xa001/0xa301` 均为 `22`，且严格满足居中公式 `334 - (3996 - 3372) / 2 = 22`（上游 `ogsq` 的 `16` 差 6 行；Track B `4000` 行居中值为 `20`，仍需确认单位）。

### 2.2 DFE 三条独立路径与 `fhpd` 横向断层/紫屏根因

1. **DRAM DFE 列表与 DFECore**：
   - 完整列表位于 **`[0xfe0a40, 0xfe1ac0)`**（`132 × 32 B`），描述符 `0xfd3fcc = {0x0f8149a0, 0x84}`，镜像源指针 `0x13a7200 -> 0xfe0a40`；DFECore D 位于 `0x11644e8 + index * 0x26`（上游 `dfelist v2` 修改 48 条记录 / 83 DWORD，寄存器索引与有效位 `83/83` 匹配）。
   - **共享风险**：`0x332e12` 返回的描述符同时被 **`0x820`、`0x8c0`、`0x2820`、`0x28c0`** 共用，直接原地覆盖会破坏其他视频模式。
2. **修改 DRAM DFE 表不能省掉 Seg 1 XIP 计算修正**：
   - XIP `0x327ab2`（`movs r1, #0x60`）传入 `0x327f98`，其中 `0x327fda..0x327fe2` 独立计算 `((r1 - 2) & ~1) * r5`；在 `H = 114` 下地址步进因子需由 `94` 变为 `112`（差值 `-18 × P`）。此外 `0x3235c2` 也独立构造了 `96, 3072, 3456, 6144`。
3. **横向断层已闭环、紫色偏色待闭环**：
   - **横向断层首要根因（强证据）**：原厂 `3456 / 36 = 96` 块 vs 全高 `4104 / 36 = 114` 块，比例 `16 / 19`，**`16 × 36 = 576` 行**，与上游实测断层周期完全吻合。
   - **紫色偏色未闭环**：`24->30`、`S5 6->12`、`44->56`、`6018->6000` 均为偶数差，排除了单行/单像素 Bayer 奇偶翻转的简单猜测，实际 packed stride、tile 起点、DFE 格式与传感器输出相位尚待进一步核实。

### 2.3 合并 `master`（`a9bc954`）后的全量 CP 静态共存审计

从 `build_a9m3_combined.py`、`build_a9m3_lens_unlock.py`、`native/a9clut/cp/cp_layout.ld`、`native/a9clut/cp/pilot_uipc_v4.c` 及 `native/pilot/a9m3/cp_ranges.h` 提取全部 **66** 个钩子/保留区间进行比对：

- **Track A（`31 + 5` 区域）**：**`0` 冲突**；
- **Track B（`31 + 5` 区域）**：**`0` 冲突**；
- **扩展至完整 DFE 列表 `[0xfe0a40, 0xfe1ac0)`、描述符 `0xfd3fcc` 及 BSS 范围**：**`0` 冲突**。
- **附带卫生发现**：Lens-Unlock 钩子 `0xb2fc9c` 尚未加入 `native/pilot/a9m3/cp_ranges.h` 的 `reserved[]`，后续应补齐地址所有权保护。

---

## 3. 推荐的端到端双模式落地路线（视频挡可选 Open Gate）

状态机：`OFF -> PREPARE -> ALL_READY -> COMMIT -> RECORDING -> STOP + DRAIN + MP4 FINALIZE -> RESTORE -> OFF`（默认启动 OFF，REC 期间冻结配置，异常中止时禁止沿用脏状态直接开录）：

1. **P0（基线对齐）**：补齐 `cp_ranges.h` 对 `0xb2fc9c` 的保留项，厘清 `build_a9m3_combined.py` 与 `lens_unlock` 的合包边界。
2. **P1（AP 菜单与会话管理）**：在 `appFw.so` 定位 Movie 菜单页及 `0x3368A4C / 0x3368BF8` 提交链，新增独立 Open Gate 规格项（`关闭 / 4K 3:2 3840×2560`），仅允许已验证的 Movie 组合开启。
3. **P2–P3（MPR & AV 双模式）**：在 `libmpr.so` 3 个汇合点（`0xD2394`、`0xD2604`、`0x21FD80`）做会话级条件分发；在 `av-cam.bin` 保留 689 行原厂表，对 49 行白名单做会话副本与 A0/A3 联动。
4. **P4（CP 条件分派与成片质量闭环）**：由于 `PilotApi` 当前仅开放 DATA/CODE 写（`RO = A9_NONE`、`BSS = RANGE`）且 DRAM DFE 列表被 `0x2820/0x28c0` 共用、Seg 1 XIP `0x327ab2`/`0x3235c2` 仍需修正，**最终固化应采用持久化 CP 条件分派器**（仅对 Movie `0x820/0x8c0` 且收到独立版本化 AP→CP OG 请求时切换传感器/S4/PD/Lrc/DFE/XIP 路径），并先攻克 `fhpd` 紫色偏色与 `ogsq` REC 重启的剩余成因。
5. **P5–P7（分阶段验证与原生菜单评估）**：先验证 HS/S `23.98p / 25p / 29.97p` 录影、封装与切回 16:9 恢复，再扩展 XAVC S-I 6 组，最后按需评估 Option 1 原生 `File Format` 枚举。

---

> 归属说明：本报告中涉及的实机故障现象（`ogsq`、`ogsqspd`、`fhpd` 576 行断层与紫屏）与对照设计文件引用自 `a9iii-open-gate-test`（[PORT_NOTES.md](../../../a9iii-open-gate-test/PORT_NOTES.md)、`dfelist_a9m3_v2.json`、`dfecore_a9m3_v1.json`、`ogsq_a9m3_v1.json`、`ogfile2560_hs_s_a9m3_v3.json`、`ogfilesi2560_a9m3_v2.json`，`GPL-3.0-only`）；其余所有地址、反汇编追踪、原厂字节核验与双模式架构均在本仓库基于原厂 `fw 4.00` 镜像独立离线复核得出。
