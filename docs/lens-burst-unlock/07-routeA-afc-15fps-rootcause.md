# 07 — 方案 A / 方案 1：AF-C 15 fps 根因离线深度审计、勘误与 2026-12-07 只读实机 AP BSS 实测

[Back to the research index](<../lens-burst-unlock-analysis.md>)

> **`hardware_ready=false`**。<br>
> 本文现包含两部分证据：**(A)** 原始 100% 离线的静态反汇编 / 二进制核验；以及 **(B) 2026-12-07 的零写入只读实机 AP BSS 探针遥测**（`camera_writes = 0`，无刷机、无 fastboot、无 NOR/NVRAM/RAM/文件系统写入）。除 (B) 的只读采样外，本文**没有**任何刷机、fastboot、相机写操作、网络访问或 `git commit`；`build_a9m3_lens_unlock.py`、`tools/`、`tests/`、`output/` 与 `docs/lens-burst-unlock/06-*` 均未被改动。`hardware_ready` 仍为 **`false`**。除 (B) 已在 §10 实测收口者外，其余运行时结论仍是需要进一步只读实机探针验证的**假设**，不是已验证结论，也不是电机安全认证。

## 1. 状态与范围 (Status & Scope)

| 项目 | 值 |
|---|---|
| 工作模式 | （A）100% 离线静态审计；（B）2026-12-07 零写入只读实机 AP BSS 探针（`camera_writes = 0`，无 NOR/NVRAM/RAM/文件系统写入） |
| 实机遥测 | 2026-12-07 只读 AP BSS 快照 4 组（`camera_writes = 0`）；详见 §10 |
| `hardware_ready` | **`false`**（本文归档不改变该值） |
| 构建器 `build_a9m3_lens_unlock.py` | 未改动 (untouched) |
| 目标机型 | `ILCE-9M3` 固件 `4.00` |
| Custom-LUT CP 基线 | `a0eb855` (`32d4395e...`) |
| 嵌入 `BUILD_ID` | `8297acd13001a7bcc79b83b643d14a11` |
| 审计对象 (CP) | stock `cpapp-b.bin`，SHA-256 `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe`，装载基址 `0x108000`，Thumb-2 原始镜像 20,872,312 B (镜像末端 VA `0x014EFC78`) |
| 审计对象 (AP) | `appFw.so`，AArch64 ELF，`97,216,960 B` |
| 备份归档 | `CX89601_CN2.bin` (及 `.id0` / `.id1`) |
| 结论口径 | `FINALIZED_OFFLINE_ROOTCAUSE_WITH_EXPLICIT_OPEN_RESIDUALS`（其中 AP 属性缓存层已由 §10 只读实测收口；CP 侧仍为显式开放残项） |

**四类证据严格分离，永不混用：**

1. **操作员人工观察**（在一台实体 `ILCE-9M3` 上，用 `SAMYANG AF 35mm F2.8 (0xC932)` 与 `Sigma 35mm F1.4 DG II (HLA)` 人工观察）。这是人工观测，不是本仓库采集的遥测。
2. **离线静态反汇编 / 二进制核验**（对 stock `cpapp-b.bin`、`appFw.so`、`CX89601_CN2.bin` 的 Capstone Thumb-2 / AArch64 反汇编与字节扫描）。
3. **只读实机 AP BSS 遥测**（2026-12-07 对运行中 `im.elf` 的 `/proc/<pid>/mem` 只读采样，`camera_writes = 0`；见 §10）。
4. **未验证的运行时假设**（需要进一步只读实机探针才能判定的开放项，尤其是 CP 侧 `lif` 直读）。

---

## 2. 实机测试矩阵与 Tier A/B/C1/C2 精确补丁表

### 2.1 操作员报告的实机观察 (operator-reported)

| 镜头 | 配置 | AF-S / MF Hi+ | AF-C Hi+ |
|---|---|---|---|
| `SAMYANG AF 35mm F2.8 (0xC932)` | Stock / Custom-LUT | `30 fps (~33 ms)` | `15 fps (~66 ms)` |
| 同上 | Tier A / B / C1 / C2 | **`120 fps (~8 ms)` ✅** | `15 fps (~66 ms)`（不变） |
| `Sigma 35mm F1.4 DG II (双 HLA 线性马达)` | Stock | **`120 fps`**（历史操作员反馈，见 §15.3） | —（本矩阵未单列 Stock AF-C） |
| 同上 | Tier C2 | `120 fps` | **仍锁在 `15 fps`** |

**关键事实：** 单字节 `0xB2FC9C`（Tier A）已足以在实机上把 AF-S/MF Hi+ 从 30 fps 提到 120 fps；Tier B/C1/C2 都在这个方向上继续补丁。但 **AF-C Hi+ 在所有 Tier 下仍是 15 fps**。操作员报告 Sigma 35/1.4 DG II 在 stock 的 AF-S/MF 即可达 120 fps，到 Tier C2 时 AF-C 依旧锁 15 fps —— 说明 AF-C 的 15 fps 锁与"镜头能否被识别/被放行到 120 boost"是**两件事**。

### 2.2 精确 Tier 补丁表（对照 `tools/build_lens_burst_test_packages.py` 核实）

| Tier | VA | expected (stock) | patched | 语义 | 改动字节 |
|---|---|---|---|---|---|
| **Tier A** | `0xB2FC9C` | `0ed1` | `0ee0` | `bne -> b`（去掉条件，恒跳到 `X=1`） | 1 |
| **Tier B** | `0xB2FC9C` | `0ed1` | `0ee0` | Tier A 编辑 | 1 |
| | `0x450A3E` | `10b1` | `02e0` | `cbz -> b`（恒走非 flagged 表） | 2 |
| **Tier C1** | `0xB2FE16` **only** | `41f22830` | `00207047` | `movs r0,#0 ; bx lr`（`B2FE16()` 恒返回 0，走 native-Sony 路径） | 4 |
| **Tier C2** | `0xB2FE16` | `41f22830` | `00207047` | Tier C1 编辑 | 4 |
| | `0xB288B6` | `c02a` | `e02a` | `cmp r2,#0xC0 -> #0xE0`（`B2887C` 范围放宽到接受 `0xC932`） | 1 |

> **重要勘误：** Tier C1/C2 **并没有**保留 Tier A 的 `0xB2FC9C`，也**没有**保留 Tier B 的 `0x450A3E`！C1 = 只有 4 字节的 `0xB2FE16` 编辑；C2 = C1 + 1 字节的 `0xB288B6`。它们用"把 flagged 镜头送到 native-Sony 路径"来**取代 (supersede)** Tier A/B 的"改 cadence 地板 / 改命令掩码"做法。Tier A 的 `0xB2FC9C` 虽是 2 字节指令，但只有 1 个数据字节不同 (`0xD1->0xE0`)。

### 2.3 报告包的标识

| 包 | `cpapp-b.bin` SHA-256 | OSPI `bswap16` SHA-256 |
|---|---|---|
| `tier-a-custom-lut-cadence-only` | `771ca9bf7e2b9e98a55806c380f2e415423004946cd4b203be24425ee5d9406c` | `8b7ee2c11725d74622588876cac88f6438d57645f518a8e6296733b9f9d74ad7` |
| `tier-b-custom-lut-cadence-plus-mask` | `9709f789408a1854ecac4b1997b9a909cbacbd4d5138d8fae19871954a95e33b` | `9cfe0cde35f09f13ff3901e7d292004ebc87e854c11641048308ae66bb4e0a4f` |
| `tier-c1-custom-lut-b2fe16-native` | `14ddfea20f749095af3df6987cc30afc4f057351a72a3a230626258cdbbc74e4` | `f9fb62a23de403a32ca18175c7cb1c99cd15993e22e4e275a0d6948577a09922` |
| `tier-c2-custom-lut-b2fe16-plus-b2887c` | `7b171c6eea4292ce8a6a647f4ef04507d3efed2bdb5a384db2cec8b48c3b3af2` | `123c11629593764aa8e4c80d2da4fde3e8191db41c0f805327eb5158be14a91f` |

四个包都保留嵌入 `BUILD_ID 8297acd13001a7bcc79b83b643d14a11`，且全部 `hardware_ready=false`。

---

## 3. `0xB2FC7C` 完整反汇编与 Sigma vs Samyang 原厂差异的数学证明

### 3.1 精确反汇编（`0xB2FC7C..0xB2FCD8`，extent `0x5c`）

| 地址 | 字节 | 指令 | 语义 |
|---|---|---|---|
| `0xB2FC7C` | `80b5` | `push {r7,lr}` | — |
| `0xB2FC7E` | `6f46` | `mov r7,sp` | — |
| `0xB2FC80` | `47f26070` | `movw r0,#0x7760` | — |
| `0xB2FC84` | `c0f23b10` | `movt r0,#0x13b` | `r0 = 0x13B7760` |
| `0xB2FC88` | `0068` | `ldr r0,[r0]` | `r0 = *(u32*)0x13B7760`（FEATURE GATE，须 ==1） |
| `0xB2FC8A` | `0128` | `cmp r0,#1` | — |
| `0xB2FC8C` | `14d1` | `bne 0xB2FCB8` | gate != 1 → `X=0` |
| `0xB2FC8E` | `f7f7fefb` | `bl 0xB2748E` | `r0 = f() = *(u32*)0x1AAF31C` |
| `0xB2FC92` | `0428` | `cmp r0,#4` | — |
| `0xB2FC94` | `12d1` | `bne 0xB2FCBC` | `f()!=4` → `X=1` |
| `0xB2FC96` | `00f0bef8` | `bl 0xB2FE16` | `r0 = B2FE16() = *(u8*)0x1BD1328` |
| `0xB2FC9A` | `0128` | `cmp r0,#1` | — |
| `0xB2FC9C` | `0ed1` | `bne 0xB2FCBC` | `B2FE16()!=1` → `X=1` **← Tier A 补丁点** |
| `0xB2FC9E` | `f7f7b5fb` | `bl 0xB2740C` | `r0 = g() = *(u32*)0x1AAF30C` |
| `0xB2FCA2` | `0128` | `cmp r0,#1` | — |
| `0xB2FCA4` | `0adb` | `blt 0xB2FCBC` | `g()<1` → `X=1` |
| `0xB2FCA6` | `4ff22850` | `movw r0,#0xf528` | — |
| `0xB2FCAA` | `c0f2aa10` | `movt r0,#0x1aa` | `r0 = 0x1AAF528` |
| `0xB2FCAE` | `0068` | `ldr r0,[r0]` | `r0 = lif` |
| `0xB2FCB0` | `10f8511f` | `ldrb r1,[r0,#0x51]!` | `r1 = lif[0x51]` |
| `0xB2FCB4` | `0806` | `lsls r0,r1,#0x18` | `N = bit7(lif[0x51])` |
| `0xB2FCB6` | `01d4` | `bmi 0xB2FCBC` | `lif[0x51].bit7==1` → `X=1` |
| `0xB2FCB8` | `0020` | `movs r0,#0` | `X = 0` |
| `0xB2FCBA` | `00e0` | `b 0xB2FCBE` | — |
| `0xB2FCBC` | `0120` | `movs r0,#1` | `X = 1` |
| `0xB2FCBE` | `4af24061` | `movw r1,#0xa640` | — |
| `0xB2FCC2` | `c0f24b11` | `movt r1,#0x14b` | `r1 = 0x14BA640` |
| `0xB2FCC6` | `097e` | `ldrb r1,[r1,#0x18]` | `r1 = cfg byte @0x14BA658`（镜像静态值 0x00，运行期 cfg） |
| `0xB2FCC8` | `0229` | `cmp r1,#2` | — |
| `0xB2FCCA` | `03d0` | `beq 0xB2FCD4` | cfg==2 → return 1 |
| `0xB2FCCC` | `0129` | `cmp r1,#1` | — |
| `0xB2FCCE` | `02d1` | `bne 0xB2FCD6` | cfg!=1 → return X |
| `0xB2FCD0` | `0020` | `movs r0,#0` | cfg==1 → 强制 return 0 |
| `0xB2FCD2` | `80bd` | `pop {r7,pc}` | — |
| `0xB2FCD4` | `0120` | `movs r0,#1` | cfg==2 → return 1 |
| `0xB2FCD6` | `80bd` | `pop {r7,pc}` | — |

### 3.2 精确布尔公式

其中 `f() = 0xB2748E = *(u32*)0x1AAF31C`，`g() = 0xB2740C = *(u32*)0x1AAF30C`：

```
X = 1  当且仅当
      (*(u32*)0x13B7760 == 1)
   && ( f() != 4
      || B2FE16() != 1
      || g() < 1
      || lif[0x51].bit7 == 1 )
否则 X = 0

最终返回值 R（被 0x014BA658 覆盖）:
   cfg==2 -> 1
   cfg==1 -> 0
   否则   -> X
```

即（gate==1 时）：`allow(X=1) ⇔ B2FE16()==0 OR lif[0x51].bit7==1 OR f()!=4 OR g()<1`。

### 3.3 `X = 0` 的真实后果：33 ms (30 fps)，**不是** 15 fps

`X = 0` 经同步链传入 `0x554D54` 的 **`param[0x31] = 1`**（`param[0x31]` 即 `!0xB2FC7C` 门），把周期下限钳到 **`0x21 = 33 ms (30 fps)`**。因此：

> **`0xB2FC7C == 0` 只把 AF-S/MF Hi+ 压到 30 fps 地板，绝不会产生 15 fps。** 这也解释了为什么 Tier A/B/C1/C2 即使把 AF-S/MF 抬到 120 fps，AF-C 的 15 fps 仍纹丝不动 —— 15 fps 根本不是这条 `X` 逻辑制造的。

### 3.4 `0xB2FC9C` 是一个 `OR` 短路分支

`0xB2FC9C` 的 `bne 0xB2FCBC` 与前面的 `cmp r0,#1` 构成"只要 `B2FE16()!=1` 就直接 `X=1`"的**短路或**。由此得到两条硬证明：

- **Samyang 35/2.8 (`0xC932 >= 0xC000`, `B2FE16()==1`)：** 必须落进 `bl 0xB2740C` 之后的 `lif[0x51].bit7` 检查才会得到原来那个 `X=0`，所以在 stock 上 **`lif[0x51].bit7 == 0`**。Tier A（在 `0xB2FC9C` 去条件）与 Tier C1（把 `B2FE16()` 打成恒 0）都**直接跳过 `lif[0x51].bit7` 得到 `X=1`**，从而放行 120 boost。
- **Sigma 35/1.4 DG II（stock AF-S/MF 即 120 fps）：** 只要满足 **`lif[0x51].bit7 == 1` 或 `lens_id < 0xC000`（`B2FE16()==0`）** 这两条**合法分支中任意一条**，就能得到 `X=1`。**本审计（离线静态部分）不猜测 Sigma 的 live `lens_id`**，也不断言它一定走哪一条；两条都是成立的放行路径。
- **2026-12-07 只读实测收口（Sigma DG II）：** 实机采样得 `current_lens_id (0x201f) = 0xC583 (50563)`，满足 `0xC583 >= 0xC000`，且 `(0xC583 & 0xFFF) = 0x583 != 0xFFF`、`0xC583 >> 14 = 3 > 2`。按 `0xB2FDD4` 写入规则（其读取的 mode 字节 `byte[0x14BA640+0x17] == 0` 分支下，`B2FE16 = ((lens_id & 0xFFF) != 0xFFF) && ((lens_id >> 14) > 2)`），在常规 `mode byte == 0` 下同样得到 `B2FE16() == 1`。因此 **`lens_id < 0xC000` 分支被实测排除**；在常规握手前提（`mode byte == 0`、`f() == 4`、`g() >= 1`）下，Sigma 得以放行 `X=1` 的剩余合法分支只指向 **`lif[0x51].bit7 == 1`**。**须显式注明：AP 侧无法直读 CP RAM 的 `lif`**，故此为"常规握手前提下的推断指向"，而非 AP 侧直接观测到的 `lif[0x51]` 位值（详见 §10.4）。

---

## 4. CP 108 项镜头能力表（`0x4509E8 → 0x017B0B28[0..0x6B]`）与高速 AF-C 行为差异

### 4.1 数据结构与调用链

- 填充器 **`0xB271FE`**：`for id=0..0x6B: RAM[0x017B0B28 + id] = 0x4509E8(id)`。这条 `108` 字节（id `0x00..0x6B`）的**字节**能力表位于 RAM `0x017B0B28`（越过镜像末端 `0x014EFC78`，是运行时 RAM 数组，不是文件内代码 `0x17BB28`）。
- 读取器 **`0xB27236`**：`cmp r0,#0x6B ; bgt -> 0 ; movw r1,#0xb28 ; movt r1,#0x17b ; ldrb r0,[r1,r0] ; !=0 ? 1 : 0`；thunk **`0xB27A20`** = `b.w 0xB27236`。
- 评估器 **`0x4509E8(id)`** 的关键分支：
  - `id==1` → 1；
  - `lif = *(u32*)0x1AAF528`，`lif==0` → 0；
  - `id ∈ 0x41..0x49` 时先过 **`byte[0x014BA660]`**（静态 0x00）与 **`0xB2744A()`**（读 `byte[0x1BD0D98]`，检查 `0x8036/0x8037/0x8038`）两道闸；
  - 位测试 `bit = 1<<((id-1)&7)`，`idx = (id-1)>>3`，`lifbit = byte[lif + 1 + idx] & bit`；
  - `mode = 0xB2FE16()`：`mode==0`（Tier C1 路径）时要求 `lifbit!=0` **且** `(byte[0x01233F18 + k*0x20 + idx] & bit)!=0`；`mode!=0` 时要求 `lifbit!=0` **且** `(byte[0x450A70 + idx] & bit)!=0`。

### 4.2 第三方掩码 vs native 掩码

| 掩码 | 位置 | 内容 | 效果 |
|---|---|---|---|
| 第三方 const 掩码 | `0x450A70` | `ff*8 00 0c 00*6` | `idx0..7=0xff`(id 1..0x40 放行)；`idx8=0x00`(0x41..0x48 全拒)；`idx9=0x0c`(仅 bit2/3，即 `0x4B/0x4C` 放行)；`idx10+=0`(**剥掉所有 `0x41..0x6B`，只剩 `0x4B/0x4C`**) |
| native altcap 行 | `0x01233F18 + k*0x20` | `k=0`：`ff ff ff ff ff ff ff ff ff ef ff ff 07 04 00 00 ...`；`k=1`：`0x01233F38` = `41 08 18 00 ...` | `k=0` 行放行 native 扩展位 `0x41..0x6B`（`idx8=0xff`、`idx9=0xef`、`idx10=0xff`、`idx11=0xff`、`idx12=0x07`、`idx13=0x04`）；`k=1` 行**清零 idx 8..15**，即**拒绝全部 `0x41..0x6B`** |

`k` 的写入链：**`0xB27298`（唯一写点 `0xB272BE: strb r0,[0x1BD0D95]`）← `0xB2C436`（仅两处调用 `0x4567DA` / `0x457192`）← `0x45572C`**。映射公式经 `0xB27298` 逐字节核实为 `k = (0x10000 >> ((arg-1)*8)) & 0xFF`（`arg=1/2 → k=0`，`arg=3 → k=1`，越界 `→ 0`）。**2026-12-07 勘误（见 §8 第 13 条 / §11.4）：** 两处 `0xB2C436` 调用**均只在 `0x45762C() == 2` 时触发**，不存在"`!=2` 则传 `arg=1`"的 `else` 分支；`arg=3 → k=1`（`0x4567D8: movs r0,#3`）与 `arg=1 → k=0`（`0x45716E`/`0x45718E: movs r0,#1`）取决于 `0x45572C` 所处的不同挂载状态机子分支，与 `0xC932` 数值无关。

### 4.3 `B2FE16()==0` 之后仍存在的三道运行期闸

1. **`byte[lif + 1 + idx] & bit`**（lif 能力位图本身必须置位）；
2. **`k = byte[0x01BD0D95]`**：要求 k 选中的 `0x01233F18 + k*0x20` 行对应位非零 —— 实务上等价于 **`k == 0`**（`k==1` 行会把 idx 8..15 清零而拒绝 0x41..0x49）；
3. **`byte[0x014BA660] == 1`**（仅对 `0x41..0x49`；另加 `0xB2744A() == 0`，其经 `0x014BA661` 检查 `0x8036/0x8037/0x8038`）。

### 4.4 29 个 `cap_id >= 0x41` 站点里真正连到 AF-C/Capture/SyncTask 的只有三个

在 29 个唯一 `cap_id >= 0x41` 的调用点中，只有 **`0x43 / 0x4A / 0x6B`**（getter 分别为 **`0xB2F87C / 0xB2F860 / 0xB2F898`**）拥有 `Camera::LC` / Capture / SyncTask 调用者。其余站点是 LIF/镜头挂载 BL、`0xB2D000..0xB30800` 区间 getter 或无标号特性门。

### 4.5 四条已核验的协议 / 行为分歧 (4 verified divergences)

1. **`0xAF65D6`（AF-C 镜头协议消息构造，2026-12-08 见 §8 #16 / §12.1 修正）**：真实发往 E-mount 镜头的线缆包头为 **`0x6B`（`BL:MOVE_FC_TRAJECTORY_A`，`0xAF3322 → 0x435FA4`）**、`ID 0x43 == 1` 时的 **`0x43`（`0xAF3326 → 0x435E90`）**，以及二者皆缺时的 **`0x1D`（`0x435E0C`）**；传入 `0xAE864C` 的 `0x45 / 0x46 / 0x41` 实为非阻塞环形事件日志编码，并非线缆操作码。
2. **`0xAA9FA6`（`MarioAfcState`）**：`ID 0x6B == 1` 时运行 5 次迭代的缩放位置 / 预测循环（`0xAAED66 / 0xAAEA62`）；`ID 0x6B == 0` 时整段跳过。
3. **`0xA924C6`（`CaptureSequence_Emount_IMX810`）**：`ID 0x6B == 1` 时构造 10 字节包（`0xADF56A`）；否则走 legacy `0xADF5CA / 0xAAA6E6` 并做 `0x700` 钳位。同时 `ID 0x6B || ID 0x43` 门控 `0xAD2C1C` 与 `0xB2FCE4`（把 `*(u32*)0x1AAFDBC` 写 `1` 或 `2`）。
4. **`0xA1AB2C`（thunk 进 `0xA1AB30`）**：仅当 `state[0x1E18] <= 8`（即 120 fps）、`state[0x1E1C] == 1`、`0xAA2186() == 0`、`0xADF5D2() == 0`，且 (`ID 0x43 || ID 0x6B`) 时，返回 Q24.8 的 **`59.94 fps = 0x00412B55`**（`16,683.333 µs × 256`）；否则返回 `0`（详见 §11.3）。

### 4.6 CP→AP 的 17 字节 LIF 包与通知

- **`0xB289F0`（2026-12-08 见 §8 #17 修正）**：构造 17 字节本地命令缓冲（头字节 `0x0A`），实为**机身→镜头（BL）同步发送队列命令**（`0xB2B3F2 @0xB2B454 → 0x45242C` `'LIF: [BL]SYNC QUE OVERFLOW'`），**不是**已证实的 CP→AP 17 字节消息。`B27236(0x43) -> byte9.bit4`，`B27236(0x5A) -> byte10.bit0`，其余来自 `lif[+0x51, +0x15A..+0x161, +0x16C]`。
- **`0xADACE2`**：IPC 通知发送器，发出 `0x70BE / 0x70BF / 0x70C0 / 0x12000006 / 0x12000008` 等消息（分别对应 `0xB2E1B0`、`0xB2E23C`、`0xB2E3E4` 等状态字 / 计数器）。

> **协议安全警示：** 在 MCU 可能并不实现 `0x45/0x46` 操作码的镜头上**盲目强制 `ID 0x6B / 0x43 = 1`** 存在 **`LIF: [BL]MOUNT_ERR RECEIVE DATA` / AF 挂死**风险。任何"伪造 0x6B 能力"的补丁都必须先证明该镜头 MCU 真正应答 `0x45/0x46`，否则不得上线。

---

## 5. CP IPC `0x01250006` 与 `0x014BA640` 运行期配置块（Task 2A 核验）

- **`0x01250006` 的原始命中：7 处**，其中 **6 处是未对齐的 Thumb 字节边界假阳性**（都是 `…06 | 00 25 (movs r5,#0) | 01…` 这种跨指令字节窗），**只有 1 处是真引用**（`0x13B24C0`）。无任何 `movw/movt` 生成该值。
- **描述符表**（并行数组）：`0x13B24C0 = {0x01250006, 0x01250005, 0x0125000A}` 与 `0x13B24B0 = {0x014BA640, 0x020FCEB0, 0x014BA740}` 一一配对，故 `0x01250006 <-> 0x014BA640`。
- **注册与分发：** `0x458050`（LIF-comms init）→ `0xADA8A8`（注册 3 条 `{msgid,handler,ctx}` 三元组，分配节点经 `0xC847B6`，绑定经 `0x5B2024`）；handler 为 **`0xADA90E`（入口 `0xADA90F`）**，它只是把参数 shuffle 后 `tail-call` 到 ARM veneer **`0xCCB7AC` → `memcpy@0x006750C0`**（即按消息 payload 拷贝填充上下文块）。
- **全镜像写者扫描：** 在 `0x14BA640..0x14BA690` 内**只有 3 处直接 store**，全部写到 **`+0x00`**（`0x451820`、`0x4552F2`、`0xB2F48E`）；**对 `+0x20 (0x014BA660)` 与 `+0x21 (0x014BA661)` 有 0 个 store**，也没有任何整块/部分 `memcpy/memset` 指向该块。
- **归档核验：** `0x01250006` 在 `CX89601_CN2.bin` / `.id0` / `.id1` 中均**不存在**（对照：真实备份记录 id `0x000300AF` 在 `.id1` 中确认存在），同时在 `appFw.so` 中也**不存在字面量**。因此该块**不是**备份归档、**不是**静态 debug/service 菜单。
- **谨慎表述：** `byte[0x014BA660]` 在冷启动时是 `0`（BSS 全零），**只有在运行期 IPC `0x01250006` 递送 `payload[+0x20] != 0` 时才可能变为非零**。本审计**不越权断言是谁在发送 `0x01250006`**（该字面量在 `appFw.so` 中缺失，无法静态闭环到 AP 发送端）。

---

## 6. AP `appFw.so` IPC `0x70BE / 0x70BF` 表与间接描述符（Option 1A + Task 2B 核验）

### 6.1 精确 `.rodata` 表（`addr == file offset`，`.rodata` 段起于 `0x3483610`）

| 表 | 区间 | 结构 | 说明 |
|---|---|---|---|
| Table A | `0x34843C0..0x34846B0` | 95 条 `(msgid, code)` | `code = msgid - 0x7008`；`0x3484530 = 0x70BE -> 0xB6` |
| Table B | `0x34866B4..0x34869A4` | 95 条 `(msgid, code)` | `code = msgid - 0x7007`；`0x3486824 = 0x70BE -> 0xB7` |
| Table C | `0x3488DC8..0x3489230` | 95 条三元组 `(msgid, msgid, 0x7FFFFFFE)` | `0x3488FF0 = 0x70BE` |

- 三块都是**真正的 IPC 命名空间注册表**：`msgid` 线性 `+1` 覆盖 `0x7090..0x70EE`，并与 `0x400000A..`、`0xA000000..`、`0x12000001..0x12000008` 等 IPC 名称空间共享同一 `.rodata` 区，**不是** Unicode/CJK/字体/ICU 表（那些是非线性且不规则）。
- **诚实的边界：** 对三块**子区间起始地址**：**0** 个静态 `adrp+add`（`ap_refs.pkl`）、**0** 个 raw 64-bit 指针、**0** 条 `.rela.dyn R_AARCH64_RELATIVE` addend 指向它们。因此**无法静态证明**存在消费 `0xB6/0xB7` event code 的 AP handler。

### 6.2 属性描述符与 getter 交叉

- **`0x852`** 描述符槽：`0x52D1898 -> 0x1d1b7b0`、`0x52D18B0 -> 0x1cfceac`、`0x52D18B8 -> 0x1d41efc`、`0x52D18D8 -> 0x1cfaacc`。
- **`0x851`** 描述符槽：`0x52D1738 -> 0x1cbc228`、`0x52D1750 -> 0x1ccb49c`、`0x52D1758 -> 0x1d41e08`、`0x52D1760 -> 0x1d525f4`、`0x52D1778 -> 0x1cfab04`。
- 这些 setter / reader 入口都**不是 BL 目标**（0 个直接 `BL` 调用者），只经属性描述符函数指针表分发；它们内部也**0 次调用** `0x63B` getter（`0x285334c`）或 `0x201F` getter（`0x2877ad4`）。
- 静态表 **`0x3B56640`（`0x851` 组）** 与 **`0x3B2AE88`（`0x596` 选项表）** 中**不含** `0x63B / 0x201F / 0x1466`，也**没有** FPS 限速规则表。
- 结论：AP 的 drive-mode / Hi+ 可用性表是 **AF 与镜头无关 (AF- and lens-agnostic)** 的；setter 只是把调用者值原样打包发送。

---

## 7. 全面排除清单 (Elimination Matrix)

| 候选 | 位置 | 结论 | 依据（静态） |
|---|---|---|---|
| `0x01BD1328` 直接改写 | `0xB2FDD4`(写) / `0xB2FE16`(读) | **排除**：唯一 writer/reader，无旁路读者 | 除 `0xB2FDD4`/`0xB2FE16` 外 0 个 movwt/pcrel 访问；故 Tier C1 打 `0xB2FE16` 即完整 |
| 全镜像 `0xC000` 范围隐藏门 | 多处 `and #0xC000`/`cmp #0xC000` | **排除**：除已知 `0xB2FE16`/`0xB2887C` 外无第二处镜头 ID 范围门 | `verdict_cp_afc_wide_search`：所有 `and 0xC000` 站点均为 exposure/ratio/LUT 位域或通用 handle 查表 |
| `0x4586F8` `Mount_GetLensModelID` 白名单 | 仅 3 个调用者 | **排除**：无 Sony 120/60/30/15 白名单，无镜头 ID 立即数 | 3 调用者体内无 `0xC000..0xD000` 立即数 |
| `0xB2F3BA -> 0xA3B5E8` | 镜头信息快照 | **排除**：`lif+0x2B/0x2C` 拷贝进 `0x17B0C48`；`0x78/0xF/0x1E` 均为 stride/位域，不是 fps | `verdict_cp_final_loose_ends` item1 |
| `0x01BD1300..0x01BD1360` + 5 个远端 setter | 邻接字节带 | **排除**：只有 `0x1BD1328` 是 `lens_id>=0xC000` 阈值；其余为 per-lens 阶段标志/计数器 | `verdict_cp_1bd13xx_and_handshake` item2；5 个远端 setter (`0xB33D3E/0xB34826/0xB36FD6/0xB315A6/0x45C364`) 1-hop 内均未读 `lif+0x2B/0x2C` |
| LIF handshake parsers `0xB2E636/B2FE6E/B3013E/B301FA/B30308/B303C6/B30438` | 挂载能力构建 | **排除**：装配能力位图/挂载记录，无 fps；对 `lif+0x01..+0x10` 无 `and/bic` 预掩码清除 | `verdict_cp_1bd13xx_and_handshake` item3 |
| `archive 0x000300AF` in `CX89601_CN2.bin @0xF2000` | 256 B 记录 SHA-256 `1af82f60b217e2756413ac44c9a5f0b2c90c2754d1199e878f4acf998508b112` | **排除作为 15fps 锁**：它就是 `0x13C1240` 指针网格指向的 min-period 地板块，内容 Hi+ `8`, Hi `33`, Mid `66`, Lo `200 ms` | `verdict_cp_1bd1328_and_378` q4：t1240(Hi+)=8，t1260(Hi)=33，t1280(Mid)=66，t12A0(Lo)=200；66 只是 **Mid** 默认 |
| `SET_DRIVE_MODE` / `SET_CAP_MODE` / `SET_AF_MODE` | `0x385874 / 0x386468 / 0x386FD0` | **排除**：`+0x12C/+0x130..+0x133/+0x124` 均为 IPC payload 原样写入；`SET_AF_MODE` 只把 `payload[8]` latch 到 `0x16B7BC8+0xB30`(+flag `+0xB2F`)，无 AF→fps 耦合 | `verdict_cp_timing_and_table` TASK2；`verdict_cp_afmode_trace` |
| `SyncTask` 下游 + `NextCapExclusion_Start` + `ReleaseInfo` + `FcFrameRateParamImpl` + 12 个 `CAP_SYNC/CAP_SYNC2` 调用者 | 时间 / 资源 / 状态机 | **排除**：无 66/67/15 立即数、无 AF-C 分支 | `verdict_cp_downstream` q4/q5；`verdict_cp_14ba640_and_capsync` task2 |
| `0xDB77F8 -> 0x6DE866` (`ddl_clkctrl_wrapper_*`) | 时钟控制描述符块 | **排除**：`{id, slow_1x_us, fast_4x_us}` 10 条 cadence 表，消费于 `0x6DE866`，属 clkctrl/VD 帧周期，非 AF-C | `verdict_cp_15fps_cadence_engine` task3；`verdict_cp_final_loose_ends` item3 |
| Q24.8 常量（`0x00412B55` 等） | `0x109C434..0x109C528` 记录表（首个匹配 `0x0109C444`） / `0xBC140C` | **排除作为 15fps**：cpapp-b 只含 `{29.97, 59.94, 119.88, 30.0}` Q24.8；15 fps 只以整数 µs 出现 | `verdict_cp_db7800_and_q248` task3 |
| `LiroSeq ParamCheckErr` (`customFps_Elec_HiPlus`) | `0x38EECA` | **排除**：只校验/记录用户设置，不钳制、不写状态、不读 lens | `verdict_cp_afmode_trace` item1b |
| AP `0x1466` / `0x11E` / `0x23EC..0x23F9` | 属性 / 规则 | **排除**：`0x1466` 已注册但 0 消费者；`0x11E` 非本 build 属性；`0x23EF..0x23F2` 是 drive-limit 枚举而非 fps | `verdict_ap_policy_callers` task2；`verdict_ap_scenarios` item2 |
| 26 个 `scenario/*.so` | `nflasha15_unpacked/scenario` | **排除**：`SET_DRIVE_MODE/SET_AF_MODE/...` 仅存在于 `.debug_str`（共享头枚举遗留），非 `.rodata`、非 import、非发送者 | `verdict_ap_scenarios` item1 |
| `nflasha5` | `0x400001000.dat` 等 | **排除**：AP DRAM 休眠 / 内存快照，不是独立固件 | `verdict_ap_scenarios` item1_partitions |
| `lensfile.bin` | `0800_appli/lens` | **排除**：按 model-code (`VX89xx/VX92xx`) 的参数/光学校正 DB，无 `0xC932`，无 fps token | `verdict_ap_policy_callers` task3 |
| `av-cam.bin` | `nflasha3` (`ORIL` 容器) | **排除**：AV/DSP/ISP 容器，无 lens/AF_C/HiPlus/15fps 语义串 | `verdict_ap_policy_callers` task3 |
| `B28810` / `B2887C` / `B2F074` / `B2F0CC` / `436F64` | 能力 / 捕获元数据 | **排除**：`B28810/B2887C` 只喂 `B2E636` 捕获/YC/NR 元数据；`B2F0CC` 写 capture/raw-tag；`436F64` 对 `0xC932` 表缺行 | `verdict_phase2_5`；`verdict_cp_upstream_lens` q3 |

---

## 8. 完整勘误与撤回表 (Errata & Retractions)

1. **朴素 2 字节步长 `branch_index.pkl` 的假别名边** —— `3C31B0→B2E636`、`3802D0→52CB2C`、`225D74→138E92` 均为假边（`0x3C31AE` 实为 4 字节 `bl 0x7F2888`，`0x3C31B0` 落在指令中段）；已由 **`linear_callgraph.pkl`**（全镜像线性重同步，8,542,539 条指令）修正。更正后：`0xB2E636`、`0x138E92`、`0x52CB2C` 均**无直接 BL 调用者**（间接/回调入口）。
2. **`SET_BOOST_FPS` (`0x38679C` → `0x16B7BC8+0x136`) 被误当作普通 Hi+ AF-C 来源** —— 实际**只在 `param[0x09] == 1`（C5 Speed Boost 按钮按住）时生效**，**不是**普通 Hi+ 机制，**不得**据此解释 AF-C 15 fps。
3. **`0x1B77CBC..0x1B77CF2` 曾被描述为"运行期由 `lif` 填充"/"不可读 RAM"** —— 实际是 `CX89601_CN2.bin @ 0xF2000` 的静态 256 字节归档 `0x000300AF`（SHA-256 `1af82f60b217e2756413ac44c9a5f0b2c90c2754d1199e878f4acf998508b112`），内容 `Hi+=8, Hi=33, Mid=66, Lo=200 ms`；`0x13C1240` 只是指向它的静态指针网格。
4. **`SET_DRIVE_MODE` / `SET_CAP_MODE` 对 `+0x12C/+0x130..+0x133` 的写入曾被描述为"常量 `0x3`"** —— 实际是**原样 AP IPC payload**：`arg0[9]`（`+0x12C`）与 `arg0[0x12..0x15]`（custom_fps[0..3]）；`0x2/0x3/0x5/0xa/0x17` 常量只写进本地参数缓冲、按 `0x1B03048+0xB8` 全局键控后再外溢。
5. **108 字节能力缓存曾被写成 `0x17BB28`（代码）** —— 实际 RAM VA 是 **`0x017B0B28`**；`0x17BB28` 是文件内代码，不被访问器引用。
6. **`0x00412B55` 曾被描述为"不透明状态 token"** —— 实际是 **Q24.8 微秒 `16,683.333 × 256 = 59.94 fps`** 帧周期（配对常量 `0x00FE9145 = 16,683,333 ns`）。
7. **`0xDB7800` 表起点偏移 8 字节** —— 真实起点是 **`0xDB77F8`**，`10 × 12B {id, slow_1x_us, fast_4x_us}`，由 `0x6DE866` 消费，属 `ddl_clkctrl_wrapper_*` 时钟控制，**不是** AF-C cap。
8. **`0xB289F0`（CP 地址）被误在 AP `appFw.so` 内检查** —— 落到了 `VAL_INT_COND_FUNC2132..2137` 的 0x403 描述符记录上，是数据不是代码；CP 侧 `0xB289F0` 才是真实的 17 字节 LIF 能力包构造器。
9. **AP `0x17C3084` / `0x18FF504..0x18FFF14` 曾被当作 `0x3484530 / 0x3486824 / 0x3488FF0` 的消费者** —— 已在 `verdict_opt1_1hop_close.json` 与 `verdict_ap_b6_b7_consumer.json` 中**撤回**：这些代码 0 个 `adrp+add` 指向上述子块，1-hop 链断裂。
10. **`0xB2FC7C` 极性 / 语义更正：**
    - (a) `0xB2FC9C` 是 **`OR` 分支**，所以 Samyang 的 `lif[0x51].bit7` 是 **`0`**，**不是 `1`**；
    - (b) Sigma DG II 满足 **`lif[0x51].bit7 == 1` 或 `lens_id < 0xC000`**（**并非**仅 `< 0xC000`）；
    - (b-1) **2026-12-07 实测收口：** Sigma DG II `current_lens_id (0x201f) = 0xC583 (50563) >= 0xC000`，且 `(0xC583 & 0xFFF) = 0x583 != 0xFFF`、`0xC583 >> 14 = 3 > 2`，按 `0xB2FDD4` 规则在常规 `mode byte == 0` 下 `B2FE16() == 1`，从而**排除 `lens_id < 0xC000` 分支**；在常规握手前提（`mode byte == 0`、`f() == 4`、`g() >= 1`）下指向 `lif[0x51].bit7 == 1`（AP 侧无法直读 CP RAM `lif`，见 §10.4）。
    - (c) `0xB2FC7C == 0` 强制 **`33 ms (30 fps)`**，**不是 `15 fps`**。
11. **`0x01250006` 的"7 处命中"实为 1 处** —— 过滤 6 个未对齐 Thumb 字节边界假阳性后，只剩 **1 个真实描述符引用 (`0x13B24C0`)**，且 0 个 `movw/movt` 物化。
12. **`0xC932` 在 `verdict_cp_15fps_cadence_engine.json` 中被当作指针字面量 `0x0123C932` 而遭否定** —— 该判定只说明 `0xC932` **不是**硬编码 CP ROM 黑名单条目；**并不否认 `0xC932` 是 Samyang 的 live 镜头 ID**（`0xC932` 作为运行时 lens_id 仍然成立）。
13. **`k = byte[0x01BD0D95]` 触发规则勘误（§4.2 原文修正）** —— 原文称"`0x45762C()==2` 传 `arg=3 → k=1`，否则传 `arg=1 → k=0`"。逐字节核实 `0x456776/0x4567CC/0x457164/0x45717E` 后确认：`arg → k` 映射正确，但**所有调用 `0xB2C436` 的分支都要求 `0x45762C() == 2`**（`!=2` 时根本不调用 `0xB2C436`）；`arg=3` 来自 `0x4567D8` 字面量 `movs r0,#3`（`0320`，非由 `r4` 派生），`arg=1` 来自 `0x45716E`（`b.w 0x4567DA` 跳过 `0x4567D8`）与 `0x45718E`（`bl 0xB2C436 @0x457192`）。
14. **`0xAE864C` 与 `BLSequencerState_FocusWait vtable[+0x14]` 语义澄清** —— `0xAF65D6` 中 `0x41` 与 `0x45/0x46` 全部经由同一跳板 `0xAE864C → [0x1A9CFD0] = 0xA18E62 → 0xA3F052(ch=1)`（非阻塞环形日志 + ch1 发包），无各自独立队列/信号量/ACK 阻塞；此外 `FocusWait` 的 `vtable[+0x14]`（`0xB1A241 → 0xB1A240`）仅为常量 **`getStateId() == 6`**，不是超时/ACK 例程（见 §11.1–§11.2）。
15. **`verdict_cp_afc_state_machine.json` 归纳段旧勘误回潮拦截** —— 该中间文件的 `case_a_vs_b_assessment`（L287–323）及 L68 意外重提了 4 条已撤回/已证伪说法（将 `SET_BOOST_FPS` 当作普通 Hi+ AF-C 来源、称 AP 因 `0x852=LOW(2)` 降速、称 `0x1B77CBC..` 为静态不可读 RAM、将 `0x00412B55` 写成状态码 `11093`）。**均不可采信**，以本文件 §8、§10、§11、§12 为准。
16. **`0xAF65D6` 真实 E-mount 线缆包头修正** —— 传入 `0xAE864C` 的 `0x41 / 0x45 / 0x46` 为事件日志码；真实发往镜头的线缆包头是 **`0x6B`（`BL:MOVE_FC_TRAJECTORY_A` @`0x436000`）**、**`0x43`（`0x435E90`）** 与 **`0x1D`（`0x435E0C`）**；另 `0xADF56A` / `0xADF5CA` 为独立尾跳 thunk（`b.w 0xAF63BE` / `b.w 0xAF6536`），不可与前邻 `0xADF52C / 0xADF58C` 合并。
17. **`0xB289F0` 方向修正** —— 并非已证实的 CP→AP 17B 消息，而是通过 `0xB2B3F2 → 0x45242C`（`'LIF: [BL]SYNC QUE OVERFLOW'` @`0x4524D4`）入队的**机身→镜头（BL）`0x0A` 同步队列命令**。
18. **`0x539DC4 → 0x5F30A8`（表 `0x113F188`）语义修正** —— 为 **`FW: NmlBwlimitSelector`**（@`0x539E44`），经 `0xBFC3AC` 配置 3 个总线带宽限制 MMIO（`0xF3002940/44/3910`），**不是** 15 fps 帧周期表；`84/167/250` 为 12-bit 寄存器域值而非毫秒/fps。
19. **`SET_DRIVE_MODE` vs `SET_CAP_MODE` 包长修正** —— 独立 `SET_DRIVE_MODE`（`0x4008`，16 B）只含 `+0x128/+0x12C/+0x124`，不含 `custom_fps`；4 个 `custom_fps` 字节（`+0x130..+0x133`）仅存在于 24 字节的 **`SET_CAP_MODE`（`0x4014`，`packet[0x12..0x15]`）** 中。
20. **`SyncTask` 基址、`0x1AAF31C` 与 5 个 `+0xB30` 候选读者修正** —— `SyncTask` 基址实为 **`0x17C9D00`**（拷贝 `0x16B7BC8` 前 `0xEF4` 字节），与 `0x2166D08` **非同址**；`*(u32*)0x1AAF31C`（`0xB2FC7C` 的 `f()`）源于 **`lif[0x22] & 3`**（`1→4, 2→1`），不是 `SET_AF_MODE`（`0x16B86F8`）；前序 5 个 `+0xB30` 候选（`0x376468`、`0x4FFE90`、`0x523D04`、`0x94152C`、`0x95B878`）均**未证实**读取全局 `0x16B86F8`（`0x4FFE90`/`0x95B878` 实为初始化写入；`0x4FFE90` 操作的是 `0x17BE470` 初始化表）。

---

## 9. 剩余未决假设（情况 A vs 情况 B）与零刷机只读实机探针方案

在 CP 侧已彻底排除"AF 模式耦合到任何 lens/command fps 控制器"（`verdict_cp_afmode_trace`：40 个含 {15,30,60,120} 立即数且调用 0xB2xxxx 的 Camera::LC 候选函数**无一**读 `+0xB2F/+0xB30`（且抽检的高优先级候选 0xA3B5E8 / 0xA5B200 / 0xA6804E / 0xAD8E7E / 0xA924C6 / 0xAA9FA6 的立即数均为步长/位掩码/对齐/栈偏移，非帧率））之后，AF-C 的 15 fps 只剩两种互斥的运行期解释：

### 9.1 情况 A vs 情况 B

- **情况 A（保守档位在上游选中）：** AF-C 时 `state[0x1E18] == 66 ms`（即 `66/…` 的保守 tier 被上游选中）。若成立，存在一条**不伪造 `0x45/0x46` 操作码**、仍能保留 legacy `0x41` 追踪并提高快门 cadence 的路径（把 drive/fps tier 从 LOW 提到更高档）。
- **情况 B（逐帧同步等待量化到 VD 网格）：** AF-C 时 `state[0x1E18] == 8 ms`，但 legacy `0x41` / `BLSequencerState_FocusWait` 的逐帧同步等待被量化到 VD 网格 `60/4` 或 `120/8 = 15 fps`（即 8 ms 请求被 `4 VD @60Hz` / `8 VD @120Hz` 覆盖为 66 ms）。

> 两种情况都只解释"确切的 15.00 fps"，**都需要一次只读实机测量**来区分；本审计不做运行时断言。

### 9.2 精确的只读对比清单（AF-S vs AF-C，均在 Hi+ 下，Samyang 35/2.8 与 Sigma 35/1.4 DG II 各测一遍）

| 侧 | 观测点 |
|---|---|
| **AP** | `0x851`、`0x852`、`0x596..0x599`、`0x63B`、`0x201F` 的 live 值与读取时序 —— **已于 2026-12-07 完成只读实测（见 §10）** |
| **CP** | `state[0x1E18]`；`0x16B7BC8+0x12C` 与 `+0x130..+0x133`；`0x014BA660`；`0x01BD0D95`(k)；`0x017B0B28[0x43/0x4A/0x6B]`；`*(0x1AAF528)` 的 `lif[+0x01..+0x10, +0x2B..+0x2C, +0x51, +0x15A..+0x16C]` —— **当前无已确认的安全只读直读通道（`confirmed_read_only_raw_lif_channel: false`，见 §10.4）** |

**2026-12-12 修正（见 §14）**。单次 `state[0x1E18]` 采样只能确定该瞬间的名义间隔。上游选档与下游等待可以叠加，区分两者的贡献需要对齐同一组连拍中的等待记录和曝光时间戳。

---

## 10. 2026-12-07 只读实机 AP BSS 探针实测结果（camera_writes = 0）

> 本章记录 2026-12-07 在实体 `ILCE-9M3` 4.00 上对运行中 AP 进程所做的**零写入只读** AP BSS 采样。全部读数来自 `/proc/<pid>/mem` 的只读读取与同一进程的 `/proc/<pid>/maps` 快照；**`camera_writes = 0`**，无刷机、无 fastboot、无 NOR/NVRAM/RAM/文件系统写入。为遵守最小披露，本章**不记录**任何 SSH 私钥路径、主机 IP、端口或原始命令，只记录可复现的进程/映射/属性坐标与哈希。

### 10.1 采集环境与安全边界

| 项目 | 值 |
|---|---|
| 机型 / 固件 | `ILCE-9M3` / `4.00` |
| 内核 | Linux `4.9.337-scel #1 SMP PREEMPT aarch64` |
| 目标进程 | `im.elf`，PID `521` |
| 运行库 | `/usr/lib/appFw.so`，`97,714,176 B`（设备在跑的 Custom-LUT `appFw.so`，与 `tmp/live_lens_probe/custom-appFw.so` 一致；原始 `LOAD0/LOAD1` 布局与 §1 stock `97,216,960 B` 相同） |
| `load_bias` | `0x7f7c5b0000` |
| 匿名私有 BSS 映射 | `7f82277000-7f85b24000 rw-p` |
| 只读采样切片 | 模块相对 `ram_va 0x7b82000..0x8030000`（即绝对 `0x7f84132000..0x7f845e0000`），`4,907,008 B`，覆盖 `14,352` 个 20 字节 getter |
| 写入计数 | **`camera_writes = 0`**（无任何写 / 刷 / 文件系统变更） |

四组快照（均位于 `tmp/live_lens_probe/`，未跟踪、未提交）：

| 组 | 场景 | 文件 / SHA-256 |
|---|---|---|
| `snap_20261207_1` | **单拍 AF-C**（`0x595 = 0`） | `snap_20261207_1.json` + `snap_20261207_1.bin`（291 B，`8db2fc8e902e4c16b25f58a2532c40971daaacff14f8f3a50473e0bb0b860fe1`） |
| `snap_20261207_2` / `samyang_afc_hiplus` | Samyang 35/2.8 **AF-C Hi+** | `snap_20261207_2.json` + `snap_20261207_2.bin`（291 B，`acb4ed781915c97743c594ef7e675b548cdbc9ac17e14b79308ac49eb2f3f28d`）；全 BSS `snap_20261207_samyang_afc_hiplus_bss.bin`（4,907,008 B，`fcc420dc175d351d6ba996898551e0aeebf700d6aeb3c819639125ef1172776e`） |
| `samyang_afs_hiplus` | Samyang 35/2.8 **AF-S Hi+** | `snap_20261207_samyang_afs_hiplus_bss.bin`（4,907,008 B，`19d68062af0d5df45a71964a63a50f880c47a1fd9b61f39538f64d19f5e1e1a3`） |
| `sigma_dg2` | Sigma 35/1.4 DG II **AF-S Hi+** | `snap_20261207_sigma_dg2_bss.bin`（4,907,008 B，`5e986271fbb14e085bcf22ffae9f2004f25bbe45e86e383b0fb59fcb722254b3`，与期望值一致） |

### 10.2 15 个核心属性三态对比表

| 属性 ID / 名称 | Samyang `AF-C Hi+` | Samyang `AF-S Hi+` | Sigma DG II `AF-S Hi+` |
|---|---|---|---|
| `0x201f` current_lens_id | `0xC932` (51506) | `0xC932` (51506) | `0xC583` (50563) |
| `0x23fb` current_lens_name | `SAMYANG AF 35mm F2.8` | `SAMYANG AF 35mm F2.8` | `35mm F1.4 DG II \| Art 026` |
| `0x11d8` lens_version | `0x90003` (589827) | `0x90003` (589827) | `0x20000` (131072) |
| `0x63b` setting_focus_mode_menu_dial | `2` (AF_C) | `0` (AF_S) | `0` (AF_S) |
| `0x595` setting_menu_drive_mode | `1` (CONT_SHOOTING) | `1` (CONT_SHOOTING) | `1` (CONT_SHOOTING) |
| `0x59b` setting_time_shift | `1` (TIME_SHIFT_OFF) | `1` | `1` |
| `0x2253` spot_boost_shooting_mode | `0` (OFF) | `0` | `0` |
| `0x2257` timeshift_prohibited_status | `0` (NOT_PROHIBITED) | `0` | `0` |
| `0x2306` lens_information_pro_lens_type | `5` (INVALID) | `5` | `5` |
| `0x851` setting_drive_mode_cont_shooting（cur `0x28579bc→0x7b96cd0`；shadow `0x28579d0→0x7b96cd8`） | cur `0` (HI_PLUS) / shadow `1` (HI) | cur `0` (HI_PLUS) / shadow `1` (HI) | cur `0` (HI_PLUS) / shadow `1` (HI) |
| `0x852` setting_drive_mode_cont_shooting_limited（cur `0x28579e4→0x7b96cf8`；shadow `0x28579f8→0x7b96d00`） | cur `2` / shadow `2` (LOW) | cur `2` / shadow `2` (LOW) | cur `2` / shadow `2` (LOW) |
| `0x596` setting_drive_mode_dial_hi_plus_in_electric_shutter | `0` (120SHOTS_SEC) | `0` | `0` |
| `0x597` setting_drive_mode_dial_hi_in_electric_shutter | `0` (30SHOTS_SEC) | `0` | `0` |
| `0x598` setting_drive_mode_dial_mid_in_electric_shutter | `2` (15SHOTS_SEC) | `2` | `2` |
| `0x599` setting_drive_mode_dial_lo_in_electric_shutter | `4` (5SHOTS_SEC) | `4` | `4` |

**重要复核点（已用本地 Python 在三份 `.bin` 上逐字节确认）：**

- `0x851` 主值 `cur` getter `0x28579bc → 0x7b96cd0` 在三份 BSS 中**均为 `0 (HI_PLUS)`**；shadow getter `0x28579d0 → 0x7b96cd8` **均为 `1 (HI)`**。
- **显式注释：** `diff_sigma_dg2_vs_samyang_named.json` 的 `core_extra_6` 命中的正是 **shadow getter**（`getter_va 0x28579d0`、`ram_va 0x7b96cd8`）——其 `0x851 = 1 (HI)` 是 shadow 值，**不是主值**；主值恒为 `0 (HI_PLUS)`。
- `0x852` 主值（`0x28579e4 → 0x7b96cf8`）与 shadow（`0x28579f8 → 0x7b96d00`）在**全部状态**（AF-C Hi+ / AF-S Hi+ / Sigma AF-S Hi+）中**恒为 `2 (LOW)`** —— 直接**证伪**“AP 在 AF-C 将 `0x852` 降为 LOW”的假设（AF-C 与 AF-S、Sigma 完全一致，并非 AF-C 专属降档）。
- **单拍 `AF-C`**（`snap_20261207_1`，drive mode `0x595 = 0`）：`0x851 = 1 (HI)`、`0x852 = 2 (LOW)`。这是单拍档位下的读数，与连拍 Hi+ 场景（`0x595 = 1`、`0x851 = 0`）不同，说明 `0x851` 随 **drive-mode 档位**变化，而非随 **AF 模式**（AF-C vs AF-S）变化。

### 10.3 全量 4.9 MB BSS Diff

**对照一：Samyang `AF-C Hi+` vs Samyang `AF-S Hi+`（samyang_afc_hiplus vs samyang_afs_hiplus）**

- 全切片原始差异 **`266 B`**，命中 **`159` 个 getter**。
- 去重 `(cur, shadow)` 后为 **`27` 个唯一 u32 属性**，外加 `0x802f39d..0x802f962` 区间 **`40` 个单向 `0→1` 的 1-byte 标志**（40 个 getter，每个 1 字节；经本地复核该区间共 40 处差异，全部为 `0→1`）。
- **精确匹配 vs `~` 邻域推断：** 27 个 u32 属性中，`diff_samyang_afc_vs_afs_named.json` 有 **10 个**有效精确注册名（`0x237 check_release_state`、`0x238 still_lock_state`、`0x24a focus_magnification_area_center_x`、`0x24b focus_magnification_area_center_y`、`0x250 af_lock_status`、`0x63b setting_focus_mode_menu_dial`〔原始 JSON 另带共享引用 `0x1 screen_type_layout`〕、`0xdb5 af_trigger_user_state`、`0xe11 auto_recognized_condition`、`0x13f4 sr_tebure_judge`、`0x1842 af_user_s1_hold_state`）；第 11 个命中 `0x2877dcc` 的原始 JSON 标签 `0x85 separate_movie_metering_mode` 为共享/误别名（按单调步长邻域实际对应 `~0x2032 input_status_key_pos_af_mf_mode_dial`）；其余 **16 个**无直接注册名，仅作 `~` 邻域推断（如 `~0xd06 battery_remain` `71→62`、`~0xd16 rssi_wifi_station_value` `-66→-62 dBm` 等），**不得**当作确定属性名。
- **`.data.rel.ro` 属性注册表：** 基址 `0x5042988`，记录步长 `24` 字节，共恢复 **`12,583` 个属性名**；其中**没有任何** `afc_max_fps` / `cont_shooting_speed_limit`（亦无 `lens_high_speed_cont` / `lens_afc_speed`）属性 —— 即 AP 属性层**不存在** AF-C 帧率上限属性。

**对照二：Sigma DG II `AF-S Hi+` vs Samyang `AF-S Hi+`（sigma_dg2 vs samyang_afs_hiplus）**

- 全切片原始差异 **`333 B`**（对比 Samyang `AF-C` 为 **`255 B`**）。
- `98` 个 u32 raw getter → 去重 **`56` 个唯一 u32 属性，`56/56` 精确解析**（全部命中注册名），分四类：**13 项真实镜头差异** + **16 项 AF-S 半按 / 场景瞬态回落 `[=AFC]`**（其值与 Samyang `AF-C` 一致，属 AF 模式瞬态而非镜头固有） + **19 项休眠唤醒 / 供电 / 卡槽 / 缓存状态** + **8 项曝光 / 辅助灯 / WiFi 遥测**。
- 另有 **`36` 个 u8 `1→0` getter**（对比 Samyang `AF-C` 为 **0** 个差异）；尾区 `[0x802f000..0x8030000)` 原始差异 **`4 B`**（vs Samyang `AF-C`）/ **`53 B`**（vs Samyang `AF-S`）。

**13 项真实镜头差异（完整列出）：**

| 属性 ID / 名称 | Samyang `AF-S Hi+` | Sigma DG II `AF-S Hi+` |
|---|---|---|
| `0x11d8` lens_version | `0x90003` (589827) | `0x20000` (131072) |
| `0x201f` current_lens_id | `0xC932` (51506) | `0xC583` (50563) |
| `0x23fb` current_lens_name | `SAMYANG AF 35mm F2.8` | `35mm F1.4 DG II \| Art 026` |
| `0x22ac` current_lens_serial_number | `0000000000` | `1410******` |
| `0x332` afmf_sw_support | `0` | `1` |
| `0x411` aperture_fno | `0x118` (280) | `0x8C` (140) |
| `0x412` aperture_fno_min | `0x118` (280) | `0x8C` (140) |
| `0x413` aperture_fno_max | `0x898` (2200) | `0x640` (1600) |
| `0x201e` background_defocus_control_resolution | `7` | `13` (0xD) |
| `0xdf8` focus_distance_mm | `0x15D` (349) | `0x3E80000` (65536000) |
| `0x22a6` absolute_focus_position_current_value | `0xFFFF` (65535) | `0xB049` (45129) |
| `0x22ad` current_normalized_focus_position | `0xFFFF` (65535) | `0xB049` (45129) |
| `0x22ae` current_focus_position | `0x15D` (349) | `0x181` (385) |

> **隐私脱敏（强制）：** `0x22ac` 的 Sigma 镜头序列号在本文一律写作 **`1410******`（10 位 ASCII，前 4 位保留、后 6 位掩码）**，本文件**绝对不写入**完整 10 位序列号。原始字节仅保留在本地未跟踪的 `tmp/` 快照中，不上行到任何 `docs/` 文件。

### 10.4 CP 侧硬件只读可见性边界

- 引用 `cp-channel-closure-verdict.json`（`task: "B2 offline closure synthesis"`, `status: "partial_closure_with_explicit_residuals"`）：`overall_verdict.confirmed_read_only_raw_lif_channel = false`、`overall_verdict.global_absence_proven = false`。即当前**没有已确认的安全 `lif` 只读直读通道**；AP 侧**无法直读 CP RAM 的 `lif`**，全局“不存在”也未被证明。
- 设备侧只读内核日志可观察到 CP 侧只有受限的 PCI / LIRO 通道，未见可用作原始 `lif` 只读出口：`pci 0000:01:00.0: [1556:1100]`（`pci_ep_cp_probe`）、`LIRO (liro) rev: IPSX64`，以及 `[ulogio] cannot open cp filter setting to /cp/filter.bin`（CP 过滤设置通道在启动期未打开）。
- 因此 §9.2 所列 CP 观测点（`state[0x1E18]`、`0x014BA660`、`0x01BD0D95`(k)、`lif` 各字段等）在本轮**未能直读**，仍归入“未验证运行时假设”。

### 10.5 本轮实测的收口结论

- **AP 空闲态属性缓存未见 AF-C 专属降档：** `0x851` 主值（`HI_PLUS`）、`0x852`（恒 `LOW`）、`0x596..0x599` 在 Samyang `AF-C Hi+` / Samyang `AF-S Hi+` / Sigma `AF-S Hi+` 三态之间逐字节一致，属性注册表亦无 `afc_max_fps` 类属性。**严谨限定：**（1）所测两支副厂镜头在 AF-C 下均为 15 fps，若存在两支镜头**共同取相同值**的能力缓存（如 `0x852=2`、`0x2306=5` 或其他 ~14,300 个相同槽位），会在互相 diff 中抵消，须用**原厂 AF-C 120 fps 镜头**对照消除；（2）空闲态快照本身不能单独排除连拍瞬间的非缓存/瞬态 IPC 策略（见 §12.3–§12.5）。
- **Sigma `0xC583` 证实 `lif[0x51].bit7 == 1` 只管 AF-S/MF 30→120 fps：** 由 §3.4 收口，Sigma 在常规握手前提下（`mode byte == 0`、`f() == 4`、`g() >= 1`、`B2FE16() == 1`）只能经 `lif[0x51].bit7 == 1` 得到 `X=1`，从而放行 AF-S/MF 的 120 fps；这与 AF-C 仍 15 fps 无关。
- **AF-C 15 fps 根因锁定在 CP 协处理器 / E-mount 镜头协议侧：** AP 侧已由本轮只读实测排除，CP 侧缺少已确认的安全只读直读通道；15 fps 只能来自 CP 的 AF-C 时序 / 等待量化（§9 情况 A/B）或 E-mount 镜头协议的 AF-C 消息路径，需后续以安全只读方式在 CP 侧继续取证。

## 11. 2026-12-07 离线 CP 状态机与间接指针收尾审计

> 在 §10 排除 AP 属性缓存层后，对 `stock cpapp-b.bin`（SHA-256 `5da0e912...`）补齐了 4 组关键状态机与间接指针的线性反汇编追踪，并对全部关键地址在 `cpapp-b.bin` 上做了原始字节复核（中间产物：`verdict_cp_afc_state_machine.json` 与 `verdict_cp_final_pointers.json`；**无**设备写入或固件修改）。

### 11.1 `[0x1A9CFD0]` 跳板与 `0xAF65D6`（`0x41` vs `0x45/0x46`）

- **`0xAE864C`** 为函数指针跳板（`movw/movt r3,#0x1a9cfd0; ldr r3,[r3]; cbz; bx r3`）。唯一写者为 **`0xAE8628`**（`str r0,[0x1a9cfd0]`），唯一安装者 **`0x1329C8`**（`@0x1329EE`）写入三槽：`[0x1A9CFD0] = 0xA18E63`（Thumb `0xA18E62`，id=1）、`[0x1A9CFD4] = 0xA18E73`（id=2）、`[0x1A9CFD8] = 0xA18E83`（id=3）；全镜像 0 处 32-bit 指针池别名。
- **`0xA18E62`** 对 opcode 无分支：`lsls r0,r0,#8; orr.w r0,r0,r1,lsl #16; orr r1,r0,#0xa; movs r0,#1; b.w 0xA3F052`。
- **`0xA3F052`** 为非阻塞环形事件日志器（写 `{timestamp, a, b}` 至 `0x14B6340` 缓冲；`channel==1` 时额外经 `0xC86A42 / 0x5BACD0` 投递小包），**无 ACK 阻塞等待、无信号量、无按 opcode 区分的独立队列或 VD 定时**。
- `0xAF65D6` 内 `0x45`（`@0xAF69AA`）+ `0x46`（`@0xAF69C0`）确由 `0xB2F898`（`ID 0x6B` 谓词 `@0xAF6962`）门控，前置包构造器为 `0xAF3322`；`ID 0x6B == 0` 走 `0xAF3326` 并经同一跳板发出 `0x41`。`0x41` 与 `0x45/0x46` 的区别仅在调用点分支与载荷构造，不在 `0xAE864C` 传输层阻塞机制。

### 11.2 `BLSequencerState_FocusWait` RTTI / vtable 与 `ID 0x4A`

- **Itanium ABI 完整解析**：mangled 名 `0xD84620`（`N6Camera4Lens26BLSequencerState_FocusWaitE`）→ typeinfo `0x10902E4`（base `0x10901BC`）→ vtable 地址点 **`0x10902C8`**（`[0x10902C0]=0`，`[0x10902C4]=0x10902E4`），全局单例 `0x13B759C`。
- **关键槽位**（逐字节复核）：
  - `+0x00` `0xB1A26B`（空 dtor）、`+0x04` `0xB1A237`（空 onEnter）、`+0x10` `0xB1A23D`（返回 `0`）、`+0x18` `0xB1A1F3`（空）；
  - **`+0x08` `0xB1A007 → 0xB1A006`（`onEvent`）**：`evt == 7` 时检查 `[obj+0x10] == 5`——相等则写入 `4`（`0xB1A01C: 0420 2061`）并切回 `None` 单例 `0x13B7584`，否则 tail-call `0xB197E2` 转 `Iris` 单例 `0x13B75A0`；
  - **`+0x0C` `0xB1A239 → b.w 0xB2F860`（退出谓词）**：查询 **`ID 0x4A` 能力位 && `0xB27D3A` 就绪**；
  - **`+0x14` `0xB1A241 → 0xB1A240`**：`movs r0,#6; bx lr`（仅 **`getStateId() == 6`**，不是超时/ACK 函数）。
- 同族 10 个状态 `getStateId = 0..9`：`None(0)`、`WaitReqLatestFirstRes(1)`、`WaitReqLatestRes(2)`、`WaitExpStartingRes(3)`、`WaitIrisManualRes(4)`、`Focus(5)`、`FocusWait(6)`、`Iris(7)`、`IrisWait(8)`、`ReqLatestSendWait(9)`。`FocusWait` 本身**不含**固定 VD 帧数或 `66 ms` 定时器（`0x7D0=2000` / `0xFA0=4000` 容差与超时位于 `Focus/Iris` 的 `0xB19F3E / 0xB1A0D4`）。
- 全镜像 `skipdata` 扫描：**`66666/66667 µs`（`0x1046A/0x1046B`）立即数 0 命中**、**无 `udiv #15`**；`BLSequencer`、`CaptureSequence_Emount_IMX810`、`MarioAfc`、`0xAF65D6` 中 **0 处读取 `0x16B7BC8`（`SET_AF_MODE` 镜像 `+0xB30`）**。`0xB2F860`（`ID 0x4A`）全镜像 11 处调用均用于能力/状态查询，不设定帧周期。

### 11.3 `state[0x1E2C]`、`state[0x1E18]` 与 `0x1AAFDBC` 闭环

- **`*(u32*)0x1AAFDBC`（彻底闭环）**：全镜像仅 1 写者 `0xB2FCE4`（在 `0xA924C6` 写 `1`/`2`；`ID 0x6B==0 && ID 0x43!=1` 时写 `1` 并**跳过 `MarioAfc 0xAA9FA6`**）、1 读者 `0xB2FCF0`（仅由 `0x467EF4` 调用，打包为 1 字节子模式喂给 opcode `0x4F` 镜头包 `0xB4C304`），**不参与快门/VD/连拍定时**。`0xAD2C1C` 仅为 `return byte[0x1BCAF9D]`（由 `0xAD2B86` 依 `[r0+0x7d4] ∈ {3,4}` 写入的有效标志）。
- **`state[0x1E2C]`（`0xA1AB2C` 返回值去向）**：`0x52DAFC` 写入 `str.w r0,[sb,#0x1E2C]`（复位写者 `0xBC8752 = 0`），`r0` 为 Q24.8 `0x00412B55`（59.94 fps）或 `0`；**SyncTask 无基于 `0` 的周期回退**。`0x995188 @ 0x996A32` 读取硬编码全局 **`0x2166D08 + 0x1E2C`** 并整块拷贝 `0x1BD4..0x1E9B` 到输出缓冲（**纯遥测**）；且 `sb` 为传入指针、`0x1E2C` 在多对象间复用，`sb == 0x2166D08` 未静态证明。
- **`state[0x1E18]`**：`0x52DA70` 写入（来自 `0x554D54`，`0x554E2C: udiv(1000, param[0x0c])`）；`0x531AC2 @ 0x53284E..0x532862` 计算 `r4 = ([fp+0x1E18] != 0 && [fp+0x1E18] <= byte[sl+0x10]) ? 1 : 0`（`sl = 0x1B77C2A`），传入 `0x539DC4 → 0x5F30A8`（查表 `0x113F188` 选择驱动模式枚举 `0..6`）。

### 11.4 `0x45762C()` 与 `k = byte[0x01BD0D95]` 精确调用链

- `0x45762C` 为 LIF 上电/握手 4 步子状态机（`'LIF: [BL][HS]POWER SEQ TIME OUT' @ 0x45777A`），由 `0x45572C` 在 8 处调用；`ret == 2` 表示握手步进条件。
- `0xB2C436`（唯一调用 `0xB27298 → 0xB272BE` 写 `k`）在全镜像仅 2 处调用，**全部要求 `0x45762C() == 2`**：
  - `0x456776` / `0x4567CC`：`ret == 2` → `0x4567D8: movs r0,#3 (0320)` → `0x4567DA: bl 0xB2C436`（**`k = 1`**，清零 `idx 8..15`）；`ret != 2` 直接跳走不调用；
  - `0x457164`：`ret == 2` → `0x45716E: movs r0,#1; b.w 0x4567DA`（跳过 `0x4567D8`，**`k = 0`**）；
  - `0x45717E`：`ret == 2` → `0x45718E: movs r0,#1; 0x457192: bl 0xB2C436`（**`k = 0`**）。

### 11.5 纯静态分析收尾后的显式开放残差

1. **`FocusWait` 的 `evt == 7` 产生者与 `[obj+0x10] == 5` 语义**，以及 `vtable[+0x08]/[+0x0C]` 的外层间接调度周期（镜头物理 ACK 耗时 vs 外层节拍）；
2. **`0x539DC4 → 0x5F30A8`（表 `0x113F188`）** 枚举值 `2↔3 / 5↔6` 的物理含义（是否影响连拍节拍）；
3. **`0x2166D08 == sb` 是否同址**（`0x1E2C` 为多对象复用偏移）；
4. **连拍瞬间（非空闲态）的运行期实测**：§10 快照均为静态空闲态；若存在不落入 AP BSS 缓存的直通 IPC `fps=15` 或 CP 运行期 `state[0x1E18]` / `lif` 状态，仍受限于 §10.4（无安全 CP RAM 只读直读通道）。

---

## 12. 2026-12-08 `gpt-6-astra` 五轮深度离线收口（R1–R5）与停机判定

> 使用 `newapi/auto/gpt-6-astra` 连续执行 5 轮（6 份 JSON，合计 `248 KB`）100% 离线只读静态审计，并在本地对核心字符串、分发表与指令字节逐一复核。**`hardware_ready` 仍为 `false`**；未触碰任何设备或构建脚本。

### 12.1 真实 E-mount 线缆协议、`NmlBwlimitSelector` 与 `0x554D54` 决策树（R1）

- **真实线缆包头（纠正 §4.5）：** `0xAF65D6` 中 `ID 0x6B == 1` 调用 `0xAF3322 → 0x435FA4`，构造包头 **`0x6B`**（`'BL:MOVE_FC_TRAJECTORY_A'` @`0x436000`，含 10 字节轨迹数据，经 `0xAF44AE → 0x436CB8` 发送）；`ID 0x6B != 1` 调用 `0xAF3326`：若 `ID 0x43 == 1 && 0xB27D3A()` 则 `0x435E90` 构造包头 **`0x43`**，否则 `0x435E0C` 构造包头 **`0x1D`**。`0x41/0x45/0x46` 仅为 `0xAE864C` 日志码。
- **`0x539DC4 → 0x5F30A8`（表 `0x113F188`）：** 字符串 `'FW: NmlBwlimitSelector err:%d mod:%d'`（@`0x539E44`），经 `0xBFC3AC` 写 3 个总线带宽限制 MMIO（ID `187 → 0xF3002940`、`189 → 0xF3002944`、`249 → 0xF3003910`；`enum 1..6` 的 ID 249 12-bit 域为 `250/84/167`）。归档 `0x000300AF` 偏移 `+0x10`（`0x1B77C2A+0x10`）实测为 **`50` (`0x32` ms)**。非 15 fps 周期表。
- **`0x554D54` 完整决策树与参数基址修正：** `0xBD193E` / `0xBD18A2` 传入 `sp+4`（且 `BD193E` 将 `stackarg0` 写 `p+0x30`、`r3` 写 `p+0x31`）；静态指针网格 `0x13C1240/1260` 按 **`u8`** 读（row0 = `8 / 33 ms`），`0x13C1280/12A0` 按 **`u16`** 读（row0 = `66 / 200 ms`），其余行全 `0` 或空指针。计算器内**无任何 AF-C / 镜头 ID 15 fps 分支**；`B2FC7C` 仅施加 `33 ms` 下限。
- **`0xB289F0` 方向纠正：** 实为机身→镜头（BL）同步队列命令（头 `0x0A`，经 `0xB2B3F2 → 0x45242C` `'LIF: [BL]SYNC QUE OVERFLOW'` @`0x4524D4`）。

### 12.2 `SyncTask` 基址、`0x1AAF31C` 真实含义与 `FocusWait evt==7` 链（R1 + R2-CP）

- **`SyncTask` 基址闭环为 `0x17C9D00`：** `0x52CA32/0x52CA3C` 装载 `sb = 0x17C9D00`，`0x52CACA → 0x95AE22` 在守卫 `0x638E5C(0x34)==0` 时通过 `memcpy@0x6750C0` 拷贝 `0x16B7BC8` 前 **`0xEF4`（3,828）字节**（含 `+0x12C`、`+0x130..0x133`、`+0xB2F`、`+0xB30`）。故 `sb` 与 `0x995188` 读取的 `0x2166D08` **并非同一对象**。
- **`*(u32*)0x1AAF31C`（`0xB2FC7C` 的 `f()`）：** 源于 `lif[0x22] & 3`（`1→4, 2→1`，写点 `0xB2C55A/0xB2CCC2/0x456274`）及受守卫包字节（`1→5, 2→2`，`0xB2C2DE`），**不是** `SET_AF_MODE`（`0x16B86F8`）。
- **`FocusWait evt == 7` 产生链：** `0x436C40 → 0x436C70`（请求 `ID 0x4A` 响应）、`0xAF47AE → 0xAF47EE`（请求 `ID 0x34` 响应）、`0xAF4118` 三处通知入口 → `0xB190C8 → 0xB2D5D8(cb=0xB190F1) → 0x566464(0x1AAFD2C)` → `0xB190F0 → 0xB188AA`（`movs r2,#7; bx vtable[+0x08]`）。错误路径亦可触发 `evt==7`，不能等同于物理成功 ACK。

### 12.3 `NextCapExclusion` + 硬件 Timer-3 延迟等待引擎（R3-BL + R4-WAIT + R5-FINAL）

- **唯一已核实的、直接受镜头能力位门控的运行期释放等待链：** `0xBB6B12 / 0xBB6CA2 → 0xADB866 → 0xB0B09E → 0xB193CE → (0xB1A43A() ? 0xB1A44E : 0xB18C32)`。
- **精确时钟与 `P` 单位证明（结合 `0x12672FD` `'FW: NextCapExclusion_Start() AfterView: interval %d.0(ms), elapsed %d.%d(ms)'`）：**
  - 硬件时钟 `0x803750`（`0xF48300E0`）= **`2000 ticks/ms`（`0.5 µs/tick`）**；
  - `P`（`parent+0xA4C`）= **Q24.8 ms（`256 units/ms`）**；Timer-3 重载值 `(r5 × 125) >> 10`（约 `32 µs/tick`，`0x502D84 → 0xF1042000`）；
  - `BEC == 0` 时 `0x10AA = 4266/256 ≈ 16.664 ms`（60 Hz NTSC，33,328 ticks）、`0x1400 = 5120/256 = 20.000 ms`（50 Hz PAL，40,000 ticks）；`BEC == 3` 时由 `0x8ED100 → 0x943E60 → 0x376954`（含虚调用 `0xA0F04A`）算得 `h2` 后按 `floor(h2 × 32 / 125)` 转换。
- **`0xB18C32` 关键分歧：** 全部 10 个 `BLSequencer` 状态（`0..9`）中，**仅 `FocusWait (state 6)` 的 `vtable[+0x0C]` 查询镜头能力（`0xB2F860 = ID 0x4A && 0xB27D3A()`）**（其余返回常量 `0` 或 `1`）。余量 `0x2710 = 10,000 ticks = 5.0 ms`。
  - 当 `special` 成立（需 `V==1 && word08==2 && word0C==1`，或 `0xB1EB8A()==1 && word0C==1`）且 `F - T <= 5.0 ms` 时，可返回 **`count = 0`** 立即结束等待并触发 **`Finish_CapInitExclusion`（@`0x4FD1E4`）与 `Finish_ExpStartExclusion`（@`0x4FD2C4`）**（事件组 `0x32`）；
  - 当 **`ID 0x4A == 0`**（且 `0xB1EB8A() != 1`）时无法进入 `special`，强制返回 **`count = max(1, ceil(R/P))`（上限 `6`）**，`0xBB6B12 @0xBB6B8E` 计算 **`r5 = P × count`** 并重装 **Timer 3**，到期后回调 `0xBB6CE4 → 0xBB6B12(obj, 1)` 反复重检（`mask 0x02/0x04/0x08` 仅喂给 `0xBB68FA` `0xF02D` 日志）。
- **备选路径 `0xB1A44E`（`*(int32*)0x1AA5184 > 2`，围绕 `0x467EF4` 的异步状态 `3..7`）：** `max(0xB1E324(), 0xAF6A3E(A, P))` 中两函数均**只返回 `0/1`**（单 `P` holdoff，不查 `ID 0x6B/0x43/0x4A` 或 AF 模式），并非无上限计数器。

### 12.4 AP→CP IPC 分发表与 `0x852` / `0x2306` / 快照复核（R2-AP + R5-FINAL）

- **CP 分发表（逐字节复核）→ AP 构造器：**
  - `SET_DRIVE_MODE`：`0x4008`（CP 表 `0x13A9518 → 0x385875`，AP 构造器 `0x33334A8`，**16 B**，不含 `custom_fps`）；
  - `SET_CAP_MODE`：`0x4014`（CP 表 `0x13A96A8 → 0x386469`，AP 构造器 `0x33371F8`，**24 B**，`packet[0x12..0x15]` 承载 4 档 `custom_fps`，表 `0x450AA18` 映射 `[120,60,30,20,15,10,5]`，由 `0x2D4F578(0x103..0x10A)` 查 `0x7358CD0 / 0x7358CA0` 树门控，两树由固定映像 `[0x49AD988, 0x49ADFA8)` 参与初始化）；
  - `SET_AF_MODE`：`0x402C`（CP 表 `0x13A97D4 → 0x386FD1`，AP 构造器 `0x332F940`）。
- **`tier_converter (0x33079E4)`**：纯查表 `0..3 → [3, 0, 1, 2]`（`HI_PLUS→3, HI→0, MID→1, LOW→2`）。已检查的 7 段 AP 构造器与 1–2 跳上游调用区间内对 `0x63B / 0x201F / 0x2306 / 0x852` 均 **0 次直接 `BL`**。
- **`0x852` 全部 12 处直接 `BL` + 2 处直读** 均为 property 锁读/事务/镜像/快照基础设施；**`0x2306` 的 `0x2921DD4`** 仅为固定 BSS 备份池 `0x8106A30` 恢复。快照函数 `0x2D53EA4` 中 `0x596..0x599` 写 `x19+0x5E4..+0x5F0`（而非 `x19+0x53C..+0x548`，后者来自无关 getter `0x2850E30..0x2850EA8`）。

### 12.5 离线分析停机判定（为何仍不具备改写 RAM 测试条件）

经过 5 轮 `gpt-6-astra` 与 24 份前序离线审计，纯静态路径已收口至三条**必须依靠实机对照硬件（而非继续离线猜测）才能跨越的硬边界**：

1. **双副厂“共同掩盖”盲区（需原厂 AF-C 120 fps 镜头只读对照）：** 两支已测镜头（`0xC932`、`0xC583`）AF-C 均为 15 fps，任何共同取值字段（含 `0x852=2`、`0x2306=5` 及 ~14,300 个相同 AP getter）在互相 diff 时会抵消；需一支**原厂支持 AF-C 120 fps 的镜头**做 2 秒只读 AP BSS 快照（若再配一支老款非 120 fps 原厂头更佳）。
2. **CP 私有 RAM 不可见（`confirmed_read_only_raw_lif_channel = false`）：** 离线无法读出连拍瞬间的 `state[0x1E18]`、`parent+0xBEC`、`h2`、`0x017B0B28[0x43/0x4A/0x6B]`、`k (0x01BD0D95)`、`0x014BA660` 与 `lif[+1..+0x10]`，且无安全易失 CP RAM 读写通道。
3. **E-mount 镜头 MCU 协议安全边界：** 离线无法证实 `0xC932` 或 `0xC583` 镜头固件是否实现 `0x6B (BL:MOVE_FC_TRAJECTORY_A)` / `0x43` / `ID 0x4A` 响应（`0x436C40`），盲目强置能力位存在 `MOUNT_ERR` / AF 挂死风险。

---

## 13. 本地未跟踪 scratch 证据索引

下列文件位于 `tmp/live_lens_probe/afc_15fps_rootcause/`，**未跟踪、未提交 (untracked / not committed)**，仅作为本次离线审计的可复现中间证据：

`verdict_phase2_5.json`、`verdict_phase3_5.json`、`verdict_routeA.json`、`verdict_cp_downstream.json`、`verdict_cp_upstream_lens.json`、`verdict_cp_a1ab2c_lens_afc.json`、`verdict_cp_cap_afc_callers.json`、`verdict_cp_timing_and_table.json`、`verdict_cp_1bd1328_and_378.json`、`verdict_cp_db7800_and_q248.json`、`verdict_cp_afc_wide_search.json`、`verdict_cp_15fps_cadence_engine.json`、`verdict_cp_afmode_trace.json`、`verdict_cp_final_loose_ends.json`、`verdict_ap_scenarios.json`、`verdict_ap_policy_callers.json`、`verdict_ap_70be_70bf_and_dispatch.json`、`verdict_cp_1bd13xx_and_handshake.json`、`verdict_cp_14ba640_and_capsync.json`、`verdict_opt1_1hop_close.json`、`verdict_cp_01250006.json`、`verdict_ap_b6_b7_consumer.json`。

这些 JSON 由离线脚本（Capstone Thumb-2 / AArch64、`linear_callgraph.pkl`、`a3_cp_refs.pkl`、`ap_refs.pkl`）产生，不含任何设备交互；`cpapp-b.bin` 的 SHA-256 在统计前后均校验为 `5da0e9124aa927f2b2fc7b47fb362522cd617fd647a4ccd45e34a5784ac675fe`。

**本轮（2026-12-07 只读实机 AP BSS 探针）新增的未跟踪文件（同样位于 `tmp/live_lens_probe/`，未跟踪、未提交）：**

- 字段快照：`snap_20261207_1.json`、`snap_20261207_1.bin`、`snap_20261207_1.txt`、`snap_20261207_2.json`、`snap_20261207_2.bin`。
- 全 BSS 切片（各 4,907,008 B）：`snap_20261207_samyang_afc_hiplus_bss.bin`、`snap_20261207_samyang_afs_hiplus_bss.bin`、`snap_20261207_sigma_dg2_bss.bin`。
- Diff 结果：`diff_samyang_afc_vs_afs_hiplus.json`、`diff_samyang_afc_vs_afs_named.json`、`diff_sigma_dg2_vs_samyang.json`、`diff_sigma_dg2_vs_samyang_named.json`。
- CP 只读可见性边界：`cp-channel-closure-verdict.json`（及其 `cp-channel-closure.json`、`cp-channel-survey.json`、`cp-channel-verdict.json` 依赖）。
- CP 离线状态机与间接指针收尾（位于 `tmp/live_lens_probe/afc_15fps_rootcause/`）：`verdict_cp_afc_state_machine.json`（仅保留其反汇编证据段；`case_a_vs_b_assessment` 归纳段含 4 处旧勘误回潮，已被 §8 第 15 条拦截）与 `verdict_cp_final_pointers.json`（注：其中 `0xb1a018` 的 bytes 字段将 `0420` 笔误记为 `0320`，`cpapp-b.bin` 实机字节已复核为 `0xB1A01C: 0420 2061` = `movs r0,#4; str r0,[r4,#0x10]`）。
- `gpt-6-astra` 五轮深度离线收口（2026-12-08，位于 `tmp/live_lens_probe/afc_15fps_rootcause/`，合计 `248 KB`）：`verdict_astra_round1.json`（154,928 B，回验 41 窗口 721 指令）、`verdict_astra_r2_ap.json`（20,145 B，指令字节全自动重解码校验）、`verdict_astra_r2_cp.json`（20,781 B）、`verdict_astra_r3_bb6.json`（19,350 B）、`verdict_astra_r4_wait.json`（18,437 B）、`verdict_astra_r5_final.json`（14,514 B）。

以上探针文件均为 `camera_writes = 0` 的只读采样与离线 diff 产物，不含任何设备写操作。

## 14. 2026-12-12 原厂 Timer 3 多次到期重放

**同样的约 66 ms 等待可以由不同条件产生。** 在 `P=0x10AA` 的合成状态下，`FocusWait` 持续至第四次到期，以及预先要求四次等待且第一次到期就退出 `FocusWait`，都能产生四次 `reload=520`。后者是人为设置的非零对照。十二份原厂归档的对应默认值均为零。两组结果均未测量曝光间隔，`hardware_ready=false`。

### 14.1 进入镜头查询之前的计数门槛

[等待链测试](<../../tests/test_lens_wait_chain.py>) 执行原厂 `NextCapExclusion_Start`（`0x4FD458`），令合成父对象的 `+0x228=1`、`+0xBEC=4`（原厂日志标记 `BOF`）、`+0xA28=2`。`0x4FD5F2..FA` 把 `parent+0x170C` 的值复制到 `+0xA4C`，随后 `0x4FD7EC → 0xBB6962` 在清空的 `obj=0x1B026AC` 上初始化等待状态。

固定 `parent+0x170C=0x10AA`，将名义间隔 `parent+0x9F4` 依次设为 `1/8/32/33/66 ms`。前 3 例 `obj+1=1`、`obj+8=0`，后 2 例 `obj+1=0`、`obj+8=0x800`（依赖本组其他输入）。五例的 `P=u32[obj+0x0C]` 都等于 `0x10AA`。这条 `BOF` 路径读取独立输入，不能从 `8 ms` 推算 `P`，也不能直接套用 §12.3 的 `BEC=0` 常量。仍需确认实机的流程选择和 `+0x170C` 的生产者。

这五例初始化均未直接重装 Timer 3。后续重放采用 `8 ms` 分支，由测试显式发起第一次 `0xBB6B12(obj,1)`，OS 标志查询返回空，定时器服务成功。该路径在 `0xBB6B38..46` 比较 `n=u32[obj+0x1C]` 与 `K=u8[0x1B0304F]`。

- `n<K` 时直接取 `count=1`，跳至 `0xBB6B88`，跳过 `0xADB866`。即使当前状态已为 `None`，仍多等一个 `P`。
- `n>=K` 时进入正常查询。每次成功重装后，`0xBB6BA4` 累加 `P×count` 到 `obj+0x18`，`0xBB6BAA` 把 `n` 加一。在本节 `r1=1` 且服务成功的条件下，两者分别记录请求时长和重装次数。其他调用方式见 §14.4。`0xBB69B0` 在初始化路径清零 `n`。
- `None` 对照下 `K=0/1/4` 各重装 `0/1/4` 次。`K=4` 且首次到期前提供事件 7 的对照也重装四次。`K` 的作用限于上述路径，其他入口或 OS 标志分支需另行判定。

### 14.2 默认配置与实际取值的区别

[双区测试](<../../tests/test_lens_archived_cadence.py>) 核对 `0x50A7C8` 调用的两套 ID 表 `0x13C057C/0x13C05BC`。首项均为 `0x30072`，目的表 `0x13C0534` 首项为 `0x1B03048`，长度表 `0x13C05FC` 首项为 `256`。因此 `K` 位于记录偏移 `+7`。

十二份地区 BK4 的第二区 `0x30072` 经独立解码及原厂 `0xC83C48` 读取，均为 256 字节全零。同时绑定两区后，用两套表分别执行 `0x566D48 → 0x5B20E8 → 0xC83B4E`，均在第一区 `0xC842E4` 查找失败，返回 `0xFFFFFFFF`，目的缓冲区的 `0xA5` 哨兵完整保留。仿真替代了信号量与错误报告服务。初始归档无法确定设备运行时的第一区内容、恢复过程或后续写入，故 `K=4` 只用于检验分支。

### 14.3 逐次到期和截止时间更新

`K=0`，初始 `F=NOW`，两个等待使能字节均为 1，`word08=2`、`word0C=1`、`word10=5`，能力缓存 `0x4A=0`，`0xB1EB8A()!=1`。每次按原厂传给计时器的回调 `0xBB6D7F` 运行，取出队列描述符后执行 `0x4FD2E0(selector=0) → 0xBB6CE4 → 0xBB6B12`。在指定次复查之前调用 `0xB190F0`，由原厂事件 7 分发将 `FocusWait` 转到 `None`。未模拟镜头物理通信，事件 7 也可能来自错误路径。

| P（1/256 ms） | 单轮重载 | 第 3 次前退出 | 第 4 次前退出 | 第 5 次前退出 | 第 8 次前退出 |
|---|---:|---:|---:|---:|---:|
| `0x10AA` | 520 | 49.92 ms | 66.56 ms | 83.20 ms | 133.12 ms |
| `0x1400` | 625 | 60 ms | 80 ms | 100 ms | 160 ms |
| `8×256`（合成对照） | 250 | 24 ms | 32 ms | 40 ms | 64 ms |

表中时长按 §12.3 推算的 `32 µs` 每重载单位推进合成时钟，不计调度开销。`P=0x10AA` 时，每轮原厂 `0xB18A12` 在两个槽位交替写入 `F+33328`，模拟时钟前进 `520×64=33280` 个半微秒计数。四轮累计请求为 `4×4266/256=66.65625 ms`，模拟经过 `66.56 ms`。两个量应分别记录。**单次 `count` 上限 6 仍允许至少八次连续的单周期重装。** 此处未测得总重试上限。

### 14.4 BOF 直接轮询绕过 Timer 3 计数门槛

**§14.3 的首次调用由测试发起，实机是否从高速 BOF 进入这条重装链仍未证实。** 已核对的 `0x4FE43C → 0xBB6B12` 受 `parent+0xBEC==3` 守卫，传 `r1=0`，可更新统计而跳过计时器重装。`0xBB6CFE` 传 `r1=1`，但属于已到期回调。因此仅凭 `obj+0x1C` 的数值也不能判定硬件定时器实际重装次数。

在 `JudgeNextAsyncLvStatusBOF`（名称串 `0x4DDC00`）中找到另一条路径。`0x4DDA44` 处 `r5==1` 时，`0x4DDA4C → 0xBB7112 → 0xBB6C86` 直接查询等待状态，绕过 `0xBB6B12`。在 §14.1 的 `8 ms` 初始化结果上，分别设置 `K=0/4`，测试每隔 33,280 个合成时钟计数调用一次 `0xBB7112(parent,0)`。第 4 次调用前送入事件 7。两组均未重装 Timer 3，`obj+0x18/+0x1C` 均保持 0。

| 查询时机 | `0xBB7112` 返回 | `obj` 活动字节 | `parent+0x6808` | `parent+0x67F1` |
|---|---:|---:|---:|---:|
| 第 1 至 3 次，仍在 FocusWait | 1 | 1 | 3 | 1 |
| 第 4 次，事件 7 已分发 | 0 | 0 | 9 | 0 |
| 第 5 次，已非活动状态的对照 | 1 | 0 | 4 | 1 |

前两列运行结果由 `test_fast_bof_poll_bypasses_timer_precheck` 覆盖。后两列另行重放 `[0x4DDA44,0x4DDAB6)`，每次指定 `r4=parent`、`r5=1`、`r8=0`、`[parent+0x5B98]=0x2120000`。`0xBB745C` 在返回 1 后读取活动字节，区分状态 3 和 4。该窗口没有执行上层完整状态机，第 5 次仅是对照，实际轮询周期与状态调度仍未知。

后续应先确定实机连拍时走直接轮询、定时器还是两者组合，再对齐 `parent+0xBEC/+0x170C/+0x6808`、`state+0x1E18`、事件 7、实际复查时刻和曝光时间戳。单独观察约 66 ms 或一次名义周期读数，仍不足以确定实际机制。

## 15. 2026-12-12 刷入反馈与 BOF 上层判定对照

**操作员反馈**。本次刷入 Custom-LUT 版，使用三阳 AF 35mm F2.8，Hi+ 下 MF 达到 **120 fps**，AF-C 仍为 **15 fps**。这是同一支镜头的模式对照，支持 Tier A 在 MF 下生效。此次未报告 AF-S、曝光设置、逐帧时间戳或机内读回哈希。原厂基线版没有本次上机记录。两个交付包均沿用 Tier A，未加入 AF-C 专用改动。

**离线复核**。对原厂 4.00 和 Custom-LUT `a0eb855` 两组基线分别用对应的交付镜像（CP SHA-256 前缀 `bcea437d` 和 `771ca9bf`）运行[完整 BOF 判定测试](<../../tests/test_lens_wait_chain.py>)，每组 15 个合成用例，均通过。等待链单套回归 18/18。两组均采用合成 `0xC932` 状态，镜头能力和时钟输入不代表本次实机。

1. `0x4FA6F0` 在 `parent+0xC02=1` 时把名义间隔写入 `+0x9F4`。测试指定 `r8=parent+0x5B98`，再进入 `[0x4DFB3E,0x4DFB96)`。两个窗口之间的实际调度未执行。
2. 该调用点在 `1..32 ms` 进入 `0x4FD458`，把 `child+0x55BC` 拷到 `parent+0x6804` 并调用 `0x4DD93C`。`33 ms` 对照跳过这两次调用。两份 Tier A 在 `lif[0x51].bit7=0` 时与各自未改基线在该位为 1 时同样得到 `8 ms`，后续分支结果一致。
3. 固定 `+0xBEC=4`、`+0x228=1`、`+0xA28=2`、`+0x5D18=+0x5D10=0`、OS 标志为空。初始 `FocusWait`、`word10=5`、能力 `0x4A=0`。`0xBB312E` 在进入镜头查询前比较 `+0xA24` 与 `+0xA28-1`，在本组 8 ms 输入下还会检查非零的 `+0xA30`。下表均为从头初始化的独立样本。

| `+A24` | `+A30` | `child+55BC` | 已送事件 7 | `+6808` 结果 | 进入 `BB7112` |
|---:|---:|---:|---|---:|---|
| 0 | 0 | 2 | 否 | 1 | 否 |
| 1 | 3 | 2 | 否 | 1 | 否 |
| 1 | 0 | 1 | 否 | 2 | 否 |
| 1 | 0 | 2 | 否 | 3 | 是 |
| 1 | 0 | 2 | 是 | 9 | 是 |

仅最后一例经 `0x4DDB52 → 0xBB71A6` 产生事件组 `0x32`、掩码 `0x20000000`。五例均未重装 Timer 3。状态号没有帧率单位，测试没有测量状态驻留时间。本次 MF 与 AF-C 的反馈已确认两种模式有速度差异，差异出现在哪次判定仍待确定。

### 15.1 计数来源与两个 50 的对照

[等待链测试](<../../tests/test_lens_wait_chain.py>) 新增两项原厂指令重放。原厂与单字节版本的等待链套件通过 20/20，另以 Custom-LUT `a0eb855` 和本次交付的 `771ca9bf…` 两份 CP 直接运行新增用例，均通过。下文的状态、时钟、忙信号和传感器参数均为合成输入。

- **`+0xA24`** 在 `0x4D6172..78` 和 `0x4E32F6..FC` 两处候选路径随条件递增。前者受 `+0x67F1` 字节控制，后者在 `0x4F1DD8` 返回后再次检查标志。尚未证明每次递增等于一次曝光。
- **`+0xA28`** 在 `+0xA21=0` 时可由 `0x4DDDDA → 0x4F01D4`（`CalcAsyncLvUnitNumBOFBase`）写入，第二个输出为 `+0xA2C`。`BEC=4` 的高速分支使用 `max(+0x9F4, u32[0x1B00504])`，保留原指令里的乘数 **255**。另一写者 `0xBB2F54` 的原厂日志为 `LvFrameCalc`，按剩余时间计算计数，只在新值不小于旧值时回写。
- **缓存中的 `50`** 来自 `0xBB12B0`（`Stg>WaitRawFullUnlock`）。在 `+0x228=1`、`+0x5D10=0`、OS 标志为空且 `0x400000` 查询持续为忙时，低 8 位循环索引为 `17` 才调用 `0xBB35B6(0x1B004FC,50)`。该函数累计两次调用才更新 `0x1B00504`。连续三组 17、18、18 次忙响应，缓存读数为 `0、0、50`。循环次数没有直接换算为毫秒。`0xBB35CE` 会清空缓存和更新计数。
- **`+0xA30` 的 `0x3200`** 经 `0x4E36A4 → 0xBB30AA` 参与计算，按 Q8 毫秒为 50 ms。守卫要求 `+0x9E4 != 0`、`+0x11C != 1`、`+0xA24 > 2 × +0xA28`、`+0x6808 == 6` 且旧 `+0xA30 == 0`。这里的 6 是 BOF 判定状态，和 `FocusWait` 的状态号分属不同对象。§15 中直接轮询得到的 3 和 9 均未触发此扩展。`0x4E36AA` 在守卫不满足时写回零。

令 `+0x7E4=1000`、`+0x7F6=1`，换算步长为 1。下列两组测试互相独立，分别设定 `+0x9F4=8`、`+0x1710=0` 测 `A28`，以及 `A24=5`、`A28=2` 且满足全部守卫测 `A30`。

| `+0x170C` | 缓存 0 时 `A28` | 缓存 50 时 `A28` | 状态 6 写入的 `A30` |
|---:|---:|---:|---:|
| 2048 | 0 | 6 | 12 |
| 4266 | 0 | 2 | 9 |
| 5120 | 0 | 2 | 8 |

在这些输入下 `A28=floor(max(8,缓存)×255 / P)`，`A30=5+ceil(12800/P)`。另以 `0xBB312E` 验证在 `A24=A30-2` 时返回 1，在 `A24=A30-1` 时返回 0。两个 50 均有独立前提，不能相加或直接换算成 AF-C 的帧率。尚需区分连拍起始即限速与长串拍摄后才降速。

### 15.2 释放优先复测与间隔缓存

操作员在建议的 AF-C 快门释放优先对照后反馈“还是只有15fps”。按对话上下文记录为该设置未改善速度，具体菜单值、快门光圈和逐帧时序未单独核实。结合 MF 120 fps，这一结果降低了仅靠切换 AF-C 优先级提速的可能性，尚未区分 AF-C 模式选择与持续驱动镜头的影响。

[等待链测试](<../../tests/test_lens_wait_chain.py>) 新增两项对照，等待链单套通过 22/22。两个新增用例也单独使用 `a0eb855` 和交付版 `771ca9bf…` 运行通过。未再次写入相机。

- `0x4C32D2..DC` 将 `0xBA2904` 读回的 `u32[0x1AEDA0C]` 归一化成 `parent+0xC02`。`0xBA2910` 清零该全局值，`0xBA291E` 饱和递增。实际拍摄时的值未知。
- 当 `+0xC02=0`，`0xBA58C8..D4` 可从 `child+0x55C0` 恢复 `parent+0x9F4`。在 `[0x4FA68C,0x4FA7A6)`，即使 `0x554D54` 重新算出 8 ms，旧间隔仍可保留。跨过 `1..32 ms` 边界时会排入 `0xBA6EC3`、参数 4，并设置 `child+0x5B50` 的 `0x04` 位。测试截在队列边界，后续异步工作尚未执行。
- 当 `+0xC02=1`，`0x4FA6F8` 和 `0x4FA706` 将新值同时写到父对象和子对象。测试分别预置 `8/33/66 ms`，交付版在此分支均写为 8 ms。**66 ms 是测试输入。尚未发现该路径自行把 8 ms 变为 66 ms 的证据。**
- `0x4FA4D4..50E` 在计算前轮询 `child+0x55D4`，该字节由 §15 的 `0x4DDAB4` 写入，也可由 `0x4DCD76` 清零。模拟另一个任务在第 2、3、8 轮清零，分别观察到 2、3、8 次 `0x64AA00(1)`。第 3 轮仅输出一次 `BOL cap module-init multiple wait` 日志。轮数与物理时间的对应关系未验证，未证明该轮询在实机 AF-C 中占用 66 ms。

### 15.3 换镜对照与 Sony AF-C 兼容档位（2026-12-12）

操作员换用适马 35mm F1.4 DG II 后反馈仍未提速。沿用本轮 Custom-LUT 测试上下文，未将其计作新的精确帧率测量，也未推断已分别测试按住与松开 AF-ON。此前 §2.1 的 Tier C2 结果单独保留。

[适马 A026 产品说明](https://www.sigma-global.com/en/lenses/a026_35_14/)确认采用双 HLA。[索尼 ILCE-9M3 连拍与 AF/AE 跟踪兼容表](https://support.d-imaging.sony.co.jp/support/ilc/products/ilce9m3/continuousshooting/en/index.php)按镜头列出 AF-C 最高 120、30、20、15 张/秒，未列入高速档的镜头通常上限 15 张/秒，SEL16F28 单列例外。FE 35mm F1.4 GM 与 FE 35mm F1.8 支持 120，FE 35mm F2.8 ZA 为 15。三阳和适马两支均未列入高速档。仅按原厂与副厂二分，无法解释原厂镜头间的档位差异。官方兼容表描述出厂行为，未披露固件如何选择档位。

实测对照降低了三阳单支镜头马达性能不足的解释力。对 `a0eb855` 与交付版 `771ca9bf…`，分别以 `0xC932/0xC583` 和 `lif[0x51].bit7=0/1` 做交叉重放。Hi+ 使用 CN2 第二区 `0x300AF`，另在合成参数表下依次请求 120、30、20、15 fps。基线在位为 0 时给出 `[33,33,50,66] ms`，位为 1 时为 `[8,33,50,66] ms`。交付版全部得到 `[8,33,50,66] ms`。这些是给定请求下的计算结果，未测得 AF-C 的实际请求值或曝光间隔。后续优先查找 120/30/20/15 兼容档位的选择依据，尤其关注同为 35mm 的原厂高速和低速对照。
