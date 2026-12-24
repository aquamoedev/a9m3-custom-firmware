# Sony ILCE-9M3 (fw 4.00) Wave 18：CP 偏色/断层/重启深度根因与视频挡 Open Gate 双模式工程规格

> 范围说明：本报告汇总 Wave 18 并行委托 `dsh-mcp`（`magpie-responses/magpie-2/gpt-6.3-astra`、`reasoningEffort: high`）完成的两项**纯离线只读**深度分析（`W18-A`、`W18-B`）。**零相机访问、零 SSH/USB 写入、零固件改写、未修改 `unpacked/`**。完整未跟踪证据位于 `tmp/open_gate/w18a_dfe_purple_and_rec_rootcause.json`（`984,089 B`，SHA-256 `9632911e6771aa80...`）与 `tmp/open_gate/w18b_movie_menu_and_session_design.json`（`212,259 B`）。

---

## 1. CP 侧四大故障根因收敛（`W18-A`）

| 现象 | 已静态证实的根因 / 触发条件 | 尚未闭合项 |
|---|---|---|
| **六条竖向紫噪**（`fhpd35`） | 相对 `fhpd` 唯一新增改动为 `0x13ad05f` = 完整 `S0` 矩阵第 20 行 **IMX810 `0x0035` (`0x80 -> 0x00`)**；清零该寄存器直接破坏 `col 7` 读出，**必须保留 `0x0035 = 0x80`** | `0x0035` 各位硬件定义及 6 通道映射 |
| **每 `576` 行横向断裂**（`fhpd`） | DFE 分块 `96`（`3456/36`）vs `114`（`4104/36`）失配（`16 × 36 = 576`）；且 DFECore D/E 与 Seg 1 XIP `0x327f98` 存在独立旧高度算式 | 实机丢行精确位置与 83 字中最小必要子集 |
| **Movie-entry 重启**（`ogsq`） | 与 `ogsqspd` 仅差两张 PD 表 90 字节；实机崩溃 PC `0x51118a` (`STR r0, [r0]`) 对应 **`"FW: S-Ele Refresh ng force exception"`**（`0x511172: CMP r0, #11` 连续恢复失败后主动触发） | PD 表 66/44 半字差异中首个报错字段 |
| **紫色偏色**（`fhband/fhtab/fhpd`） | `fhband` 仅改 `S0 col 9->7` + `0x1082f04` 即偏品红，排除 PD/Lrc/S1 为必要诱因；同时排除简单 RAW12/RAW14 猜测（`0x323314` 对 `820/8c0` 与 `5002` 均用乘数 `8/8`，仅 `a000` 用 `14/14`；DFE `a2.0:9a..a4` 全相同）；`a2.0:ad`（`00010400 -> 00020800`）为主要候选 | 具体是 OB/黑电平、通道排列还是读出格式失配 |
| **REC-start 重启**（`ogsqspd`） | 用原厂 PD 仍于 REC 重启，高画幅 `Lrc` 与原厂 DFE 输出存在明确几何冲突 | REC 时的实际异常 PC 与首个报错消费者 |

### 1.1 `S0` 传感器矩阵（`0x013acd7c` 113 行、`0x013add84` 增量 33 行）关键发现

- **完整矩阵 `col 9 (0x8c0)` vs `col 7 (0x5002)` 仅差 10 个寄存器**（`col 9` vs `col 3` 差 12 个，`col 7` vs `col 3` 差 5 个）：
  - `0030` (`11 -> 10`)、`0031` (`09 -> 00`)、`0032` (`5F -> 00`)、`0033` (`68 -> A0/E0`)、`0035` (`00 -> 80`)、`0036` (`18 -> 1C`)、`0038` (`10 -> 13`)、`0039` (`00 -> 01`)、`0126` (`82 -> D6/36`)、`0128` (`82 -> D6/36`)（`col 3` 另变 `0127/0129`: `01 -> 02`）。
- **两大寄存器级定量关联**：
  1. `LE16(0x0033, 0x0034)` 与 `0x1082cc4` `f11` (`[11]`) 在**全部 50 个基础模式上 100% 相等**（`col 9 = 360`、`col 7 = 416`、`col 3 = 480`）；`0x0031 = 9` vs `0` 与宽度差 `6018 - 6000 = 2 × 9` 吻合。
  2. **增量矩阵 `0x013add84` 中 `col 9 -> 7` 仅变 `0x0031: 09 -> 00`**，**不含 `0x0035`**——持久化条件分派器必须区分完整装载与增量切换，防止传感器状态残留。

### 1.2 XIP `DFE:setDmaParam` (`0x327f98`) 行距守恒律 & `DFECore E`

1. **XIP 地址步进守恒律（`0x323d50/64 -> 0x327a8a -> 0x327ab2 -> 0x327f98`）**：
   - `Q = 6144 × 8 / 8 = 6144`，**`P = 3072 × 8 / 8 = 3072`**；
   - `out+0x10 = 37Q - 256 + N × P`，`out+0x14 = -(((H - 2) & ~1) × P)`（flag=16 时额外 `-2P`）；
   - 当 **`N = H = 96`** 时两项代数和为 `521,984 - 288,768 = 233,216`；当 **`N = H = 114`** 时为 `577,280 - 344,064 = 233,216`；**只改 `N` 或 `H` 之一会产生 `55,296 B`（`18 × 3072`）的偏移差**。
2. **`DFE` 列表选择器（`0x332b74`）与 `DFECore E`**：
   - `820/8c0` 描述符 `0xfd3fcc`（`132` 行，`[0xfe0a40, 0xfe1ac0)`，619 个有效寄存器槽）；`5002` 为 `0xfd3fb4`（`118` 行，`0xfdd720`，输出宽度参数不同，不可整表直接照搬）；`a301` 无专用分支且 `0x3321d4` 第二遍索引可将 `idx 6` 重映射至 `54`（`6000×4000` D 行）。
   - **新发现 `DFECore E` 表与 PD `66/44` 差异的强结构关联**：原厂 4K `E = 3048 × 94`，而 `0x5002` **`E = 1536 × 228`**；在 `fhpd` 完整移植的 `0x5002` PD 表中，`+0x0a4/+0x114 = 228`、`+0x120 = 227`、`+0x14e = 1535 (= 1536 - 1)` 与 `DFECore E` 精确吻合（`ogsq` 则只改了 37 半字导致与 `fhpd` 差 `66 / 44` 半字）。
   - PD 键值由原厂字符串 `"CamCore: No ZafSgcTable. imgmode=%d[%d], flip=[%u,%u], isLadd=[%d]"` 证实：`+8/+9` 为 `flip`，`+0xa` 为 `isLadd`。

---

## 2. 视频挡 Open Gate 双模式工程规格（`W18-B`）

继续选定 **Option 2**（独立易失性菜单项 + 会话级双模式分发，零新增 Backup ID、不污染 MR、默认关闭走 100% 原厂 16:9 路径）。

### 2.1 `appFw.so` 视频挡菜单页定位（与 Custom-LUT / Custom Sounds 零冲突）

- 目标候选页：Group `5`（`0x49B8668`）→ **Screen Record `0x49B8678`**（`Screen ID 0x1B`、`Title 0x02006069`、`+8 = 6`，步长 `0x238`，6 行 `0x200..0x210`）：
  - Slot 3 (`0x203`, `0x52CD3D8`)：6 选项 File Format 候选（选项表 `0x52CDEE8`）；
  - Slot 4 (`0x204`, `0x5368478`)：11 子项 Movie Settings 候选（首两子项 `0x205` / `0x206`）；
  - **插入位置**：位于 `0x204` 后、`0x210` 前（原厂索引 `5`），私有命令 `OG_MOVIE_SPEC`（`关：16:9 3840×2160` / `开：4K 3:2 3840×2560`），不复用 `0xC6/0xC7`、`0x223EB14`、`Screen 7 (0x49B31F8)` 或 `0x59E..0x5A2`（静态冲突数为 **`0`**）。
- **XAVC HS 4K 帧率边界核实**：Backup 表仅存在 HS 4K `60p/50p (0x214)`、`24p (0x216)`、`120p/100p (0x218)`，无独立 `30p/25p` 项；XAVC S 4K 具备完整 `0x21A / 0x21C / 0x21E / 0x220`（24p/25p/30p/50p/60p/120p）。OG 继承原厂实际允许的帧率。

### 2.2 录制会话完整生命周期锚点

- `appFw 0x3367BB0` 同时包含 `0x3368A4C` 与 `0x3368BF8`（按输入 `+0x67` 分支，均经 PLT `0x17BE120` 调 `libmpr 0xF20EC SetMovieRecParam`，拷贝 `0x1D1 B` 至 `0x38F5A0`）。
- 全程生命周期：`PrepareRecStart`（`0x335458C / 0xCF758`）→ `EnterRec`（`0x33707D4 / 0xD89B4`）→ `RecStart`（`0x3370B8C / 0xDCF30`）→ `RecStop`（`0x3370DE8 / 0xD9240`，仅触发 `DRAINING`，**禁止此时恢复 OFF**）→ `EnqueueExecEncClose`（`0xDA67C`）→ **`EnqueueExecEventAllMovieWriteFinished`（`0xDA690`）** / **`NotifyAllMovieWriteFinishedParam`（`0xCC3C8`）** → `ExitRec`（`0x337094C / 0xD8DAC`）。
- 状态机：`OFF -> ARMED -> PREPARING -> READY -> ACTIVE (支持文件分段延续同一 session_id) -> DRAINING -> RESTORING -> OFF`。

### 2.3 MPR → AV 高度传播链与 AV 双模式最小设计

- **单路 / 双路发送链已追至 `osal_snd_msg`**：
  - 单路：`ExecEncOpen 0xD2730 -> SetEncOpenParam 0xD2260 ([x19+0x68/+0x6a]) -> Codec::EncOpen 0x280EF0 (MsgID 0x210, Cmd 0, 0x98 B) -> SendMsgToAvbbc 0x27C3B8 -> osal_snd_msg`。
  - 双路：`SetEncOpenParam (x20) + SetEncOpenParam2 (x20+0x98) -> Codec::EncOpen2 (MsgID 0x210, Cmd 5, 0x130 B)`，**第一路高度在 `+0x6A`，第二路高度在 `+0x102`**（OG 仅允许主视频流生效）。
- **AV 接收端**：`0x226F10` 拷贝 `0x98 B` → `0x21B824 -> 0x21C2AC -> 0x2233C8 (A1, [x19+0x0A])` 与 `0x21B30C (A0, 同一指针 [x20+0x0A])`；A3 `0x1973A0` 读取独立对象 `+0xA0/+0xA2`。
  - **关键边界（P0-08 / P0-09 阻断项）**：MPR payload `+0x6A` 到 AV req `+0x0A` 存在 `0x60` 偏移差（尚缺接收端解包转换指令证明），且 A3 对象 `+0xA2` 构建来源尚待追踪。因此“零新增 AP→AV IPC 的高度键控双模式”列为**首选方案、待 P0-08/P0-09 实证**。
- **AV 双模式细节**：
  - 保留原厂 689 行 A1（其中 211 行为 `3840×2160`，0 行为 `3840×2560`），去重确认 **49 行候选白名单**及 49/49 对应 A2 profile（缺失 key 为 0）；单路私有 A1+A2 核心数据仅需 **`0x190`（400 B）**。
  - 纠正 `W17-A` 一处立即数细节：`0x21B3BC` 实际指令为 `cmp x24, #0x21c, lsl #12`（`0x21C000 = 2,211,840`，`3840×2160` 与 `3840×2560` 均高于该值，`0x21C000 × 4` 为容量比较参考）；`3840×2560` 单帧像素为 `3840×2160` 的 `118.52%`，`0x39261C` 需结合实机吞吐与 DMM 容量验证。
  - `av-cam.bin` 尾部至 `limit` 的 `0x25ADF8`（~`2.355 MiB`）保留为候选空间，空闲归属与缓存一致性未证前不固定地址。

### 2.4 AP → CP 独立 `OG RPC v1` 协议与合并构建 P0 清单

- **无冲突协议提案**（复用 MQ `0x90030001`、`msg[0]=5`，固定 32 B，不侵占 `0x41F0` Custom-LUT、`0x7E/0x0004` Pilot v4 与 `PILOT_ST [0x111FC0, 0x112000)`）：
  - `msg[1] = 0x70..0x73`（`OG_PREPARE` / `OG_COMMIT` / `OG_RESTORE` / `OG_STATUS`）；
  - `msg[2..3] = 0x41F1`（注：需再核查 Sony 原厂协议未使用 `0x41F1`）；
  - `magic = 0x31474F41`（ASCII `"AOG1"`）；载荷携带 `sequence / boot_epoch / session_id / tuple_id / width / height / flags`。
  - 挂接点：`native/a9clut/cp/rpc_handler.c:227–241` 与 `native/a9clut/ap/ap_ipc_worker.c:168–205`。
- **P0 基线清理项**：
  1. 在 [build_a9m3_combined.py](../../build_a9m3_combined.py#L1289) 中补齐独立 `lens_unlock` / `open_gate` 特性开关（当前 `"lens_unlock": False`）；
  2. 在 [cp_ranges.h](../../native/pilot/a9m3/cp_ranges.h#L16-L23) 的 `reserved[]` 中加入 Lens-Unlock 页面 `[0x00b2f000, 0x00b30000)`（覆盖 `0xB2FC9C`），防止与 Pilot 写入冲突；
  3. 闭合 P0-06（Movie 页面中文资源与模型回调确认）、P0-08（MPR `+0x6A` → AV `+0x0A` 解包链）与 P0-09（AV A3 `+0xA2` 构建源）。

---

> 归属说明：本报告中引用的实机故障现象（`fhband`、`fhtab`、`fhpd`、`fhpd35`、`ogsq`、`ogsqspd`）与对照设计（8 份 JSON、`PORT_NOTES.md`）归功于 `a9iii-open-gate-test`（`GPL-3.0-only`）；其余所有寄存器对照、XIP 行距算式、`DFECore E` 发现、`appFw.so` 菜单页、`libmpr` 生命周期、AVBBC IPC 追踪与 `OG RPC v1` 规格均基于原厂 `fw 4.00` 镜像在本仓库独立离线复核产出。
