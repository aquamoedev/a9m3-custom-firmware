# 目标 3 · A9M3 自定义快门声音

状态：**播放链真机已验证；菜单文字已就位；槽位库/导入规范与离线工具交付；菜单接线代码待做。**
日期：2026-10-30 · 对象：ILCE-9M3 4.00

## 1. 目标界面（与目标 2 的菜单补丁配合）

```
拍摄 > 快门/静音
  [6] 自定义快门声音 = 关 | 快门声音A | 快门声音B | 快门声音C | 快门声音D
  [7] 导入快门声音   = 导入/编辑 | 删除所有
```

行为规格（本项目的验收定义）：

| 项 | 行为 |
|---|---|
| 关 | 不注册任何自定义声音，全部快门类别播放原厂声音 |
| 快门声音A/B/C/D | 机械、电子前帘、电子快门、连拍各档全部使用所选槽位的音频；光标移到 A/B/C/D 上**自动播放预览** |
| 导入/编辑 | 进入快门声音槽位列表（表头：快门声音 | 媒体名称）；确认可对 A/B/C/D 槽位执行替换、删除、从媒体卡导入；**未导入过的槽位确认后直接进媒体卡选择界面** |
| 删除所有 | 先清选择、再删四个槽位（崩溃安全顺序） |
| 导入路径 | 媒体卡 `/Private/Sony/PRO/Sound`，扩展名过滤 `.wav` |

## 2. 已验证的播放链（真机）

播放不替换 `Dslr_Emnt_High_10FPS_Kasha.bin`/`SysSound.bin`/`beeplist.txt`，
走"启动桩 + 外置钩子 + kind 注册"：

```
/usr/lib/appFw.so（启动桩）
  └─ 启动早期 dlopen /usr/lib/a9soundhook.so（GOT 复用，无 .text 盘上改动）
       └─ 读 /usr/share/avsystemsound/custom-shutter.bin（filter-0 载荷）
            ├─ AP/CP 声音缓冲分配、双向传输、逐字节比对
            └─ 按注册计划把载荷注册到全部快门 kind：
               3=KASHA(单张+10fps) 7=CONTINUOUS 8/9=20fps 11=60fps 12=120fps
```

* **kind 覆盖是必须的**：只注册 kind 3 会漏掉 15 fps 以上连拍（各档走
  continuous kind，带 first/loop 循环几何，来自 beeplist.txt）。
* **循环窗口取攻击音**：连拍 kind 重复播放 loop 窗口；衰减尾部循环会变成
  嗡嗡声，所以连续 kind 丢弃前导（first=0）、保留原厂 loop 长度以对齐帧周期
  （0x4E0 = 50.4 ms @24 kHz）。
* **真机结果**（2026-10-28 会话，a9m3-live-session 记录）：格式检查、AP/CP
  分配、双向传输、逐字节比对、kind 注册全部 `status=0`；**但启动桩当时未
  装**，为运行时注册。2026-10-29 的拔电池冷启动实验证明 `.init_array` 接管
  在运行进程里被 `/tmp_wbshd` 热启动镜像绕过（见 docs/02 §6）——
  **持久化注入点必须落在 .text 或 worker 触发，这是当前最重要的未闭环项**。

钩子源码：`native/a9m3_sound_boot_hook.c`；构建：
`build_a9m3_sound_boot_hook.py`（产物 `artifacts/boot-hook/boot-hook-build-05/`，
hook 8,520 B，sha256 `1998b709…`）。

## 3. 音频格式与槽位库

filter-0 块格式（与 A7M4 Sysnd format 0 同族）：24 kHz、每 32 B 一块 = 1 B
指数 + 31 B 量化样本，64 B 对齐。KASHA 原生槽 2,944 B（0xB80）≈ 118.8 ms；
钩子载荷缓冲 51,200 B ≈ 2.07 s。

**出厂演示音 A/B/C/D**（`make_click.py` 合成，`artifacts/sound/click-01/`）：
四个不同音色的快门瞬态（噪声攻击 + 低频 thump + 金属 ring，30 ms 内衰减到
静音），逐槽对应菜单的"快门声音A/B/C/D"。

**槽位库**（`sound_slots.py`，`/setting/csnd/`，对齐 A7M4 csnd 配方）：

```
/setting/csnd/slot_a.bin .. slot_d.bin   "A9CSND01" + u32 长度 + filter-0 载荷
/setting/csnd/selected                   u32 LE: 0=关, 1..4=槽 A..D
```

写规则：临时文件 → fsync → 原子改名；坏文件按空槽处理（绝不把损坏当噪声）；
"删除所有"先清选择再删槽。离线命令：`init/status/import/select/clear`
（烟雾测试通过，见 README 验收表）。

## 4. 媒体卡导入（`wav_import.py`）

`/Private/Sony/PRO/Sound` 的导入规则（离线工具与机内导入器共用同一契约）：

1. **扩展名过滤**：只提供 `*.wav`/`*.WAV`；其余条目不进入解析器；
2. 文件名安全检查（无路径分隔符/`..`/隐藏文件）；
3. RIFF/WAVE，格式标签 1（整数 PCM）；浮点(3)/扩展(0xFFFE)/压缩全部拒绝；
4. 单/双声道、8/16/24/32 位、8–192 kHz；
5. 源文件 ≤ 1 MiB；转换后 filter-0 载荷 ≤ 51,200 B（钩子缓冲，≈2.07 s），
   超限拒绝并报出预算；
6. 转换：单声道混音 → 24 kHz → filter-0 编码（复用 a7c2 shutter_sound 的
   `native_codec.encode_filter0`，与出厂 click 载荷逐字节一致验证通过）。

```powershell
python wav_import.py scan    --dir <卡>\Private\Sony\PRO\Sound
python wav_import.py validate --wav <卡>\Private\Sony\PRO\Sound\click.wav
python wav_import.py convert --wav click.wav --out slot_b.bin
python sound_slots.py import --store <store> --slot b --payload slot_b.bin
```

## 5. 菜单接线代码（已实现 + 离线验收；两个硬件步骤待做）

### 5.1 已交付的组件（2026-10-30 本轮）

| 组件 | 文件 | 状态 |
|---|---|---|
| 接线跳板模块 | `native/csnd_wiring.c` | ✅ 编译通过；**Unicorn 逻辑验收 11/11 PASS** |
| 跳板构建/验收器 | `build_csnd_wiring.py` | ✅ `compile`/`selftest`（编译+处理函数+门桩 Unicorn 验收）可用；`candidate` 模式已实现（桩汇编器/洞放置/调用点改写），等 sweep 配置即可产出候选 |
| 选择感知钩子 v3 | `native/a9m3_sound_boot_hook.c` | ✅ 编译通过（9,872 B，`f2fc125f…`）；读 `/setting/csnd/selected` → 槽位文件 → 载荷，回退旧文件；报告新增 `source`/`selected` 字段（版本 3，魔数 `A9SBOOT3`） |
| 真机键识别扫描 | `read_backup_sweep.py` | ✅ 脚本就绪（快照式 getBackupPresetData，两次调用全量映射）；需真机执行（只读，不改机）；**本轮实测：相机未连接** |

### 5.2 本轮逆向新定位（4.00 布局）

| 目标 | 结果 |
|---|---|
| Backup 存储层 | appFw 导入 `Backup_write`/`Backup_read`/`Backup_write_setting_attr` 等（PLT：`Backup_write`@`0x17BC800`）；包装模块集中在 `0x33A0xxx`；`/tmp/setting.bin` + `lib_backup.cpp` |
| 设置提交漏斗 | `model::model_setting_value::commit()` @`0x2DC47xx`（日志串 xref 定位）；`model::write_all_setting()`、`load_mr/save_mr` 同族 |
| 值记录回调 | 描述符 +0x80/+0x90 = 逐选项取值谓词（读设置快照字节），不是 setter |
| 参数名表 | `release_without_lens`/`release_without_card` 名字串在 rodata（`0x477477B`），引用方式未解（无指针/偏移命中） |
| 确认写库键 | **静态已定位（待真机复核）**：行 6 → `0x02CF0543`（供体 BKID 0x0543 = `BKID_APP_SETTING_PICTUREPROFILE_GAMMA_STILL0`），行 7 → `0x02CF0439`（供体 BKID 0x0439 = `BKID_APP_SETTING_CUSTOM_KEY_MOVIE_AF_ON_BUTTON`）。依据：备份键格式 `(0x02CF << 16) \| BKID` 已在机身验证（`set_a9m3_auto_customize.py` 的 0x02CF0B19 ≡ BKID 0x0B19）；接管行的描述符指向供体，确认写的是**供体的设置**。`read_backup_sweep.py --guided` 仍须跑一遍做单键位移复核 |
| 确认/光标调用点 | **未定位** —— 属于机身常驻 `gui.so`（不在固件包内），只能真机断点测 |

### 5.3 跳板架构（已实现并验证）

```
确认路径 .text 跳板（site 由 sweep 定位）:
    原调用点 → B gate → 保存 x30
        csnd_on_confirm(key, index):
            key ∈ {ROW6, ROW7} 且 index 合法
              → 原子写 /setting/csnd/selected（tmp+rename，syscall 直发）
              → 返回"已处理"，跳过原包装调用（旧设置零污染）
            否则 → 尾调原包装
光标路径 .text 跳板:
    csnd_on_cursor(key, index, entered):
        行 6 光标进入 1..4 → 写 /tmp/csnd.preview 门铃（槽号）
        离开/其他 → 门铃 = 0xFFFFFFFF（恢复存储的选择）
    消费方 = 钩子侧常驻线程（v2 里程碑，见 §5.5）
```

跳板是**纯代码**：决策只读寄存器实参、副作用全是直接 syscall、无重定位、
无 TLS——精确满足 docs/02 §6 的热启动镜像约束（.text 文件页冷启动保留）。
键常量由构建器生成的头注入（`CSND_KEY_ROW6/ROW7`），桩只搬运寄存器。

**Unicorn 验收两层（全部 PASS）**：

1. **处理函数逻辑**（`build_csnd_wiring.py compile`，12/12）：确认(行6,槽2)
   → `selected` = 02 + 门铃 02（**v1 确认即试听**）+ 原子改名 1 次 + 返回
   "已处理"；行 7/未知键 → 放行且零文件副作用；光标进入槽 3 → 门铃 03；
   离开 → 门铃 FFFFFFFF；关(槽0) → `selected` = 00 且门铃清除。模拟层含
   SVC 文件系统（openat/write/close/renameat，x1/x3 路径寄存器约定）。
2. **门桩执行**（`build_csnd_wiring.py selftest`，3/3）：把组装出的门桩机器码
   放进 Unicorn 实际执行——handled 路径写 `selected`+门铃并返回成功值、
   **未到达**包装哨兵；passthrough 尾调到达包装哨兵且零写副作用；光标门桩
   到达原处理器哨兵并写门铃。桩编码、寄存器搬运（w20/w21/w22 → x0/x1）、
   x30 保存/恢复全部实证。

### 5.4 上真机前的步骤（2026-10-31 修订：键已定案；QEMU 路线与数据补丁路线均已排除）

**关键架构发现（a9m3-qemu M4 文档 + 本轮 WBI 定案）**：`gui.so`/`subapp.so`/
`AppConfig.so` **不在固件更新包里**——真机菜单 UI 前端存在于机身独立分区
（固件更新只 fsck 不整写的分区之一）。推论：(1) QEMU 里永远无法驱动真实
确认路径（前端不在固件内，M4/M5 的菜单由 menuui.c 自绘）；(2) 确认/光标
路径属于机身常驻的 gui.so 渲染器，静态逆向没有它的二进制；(3) ~~只改 appFw
数据就能改变真机菜单~~ **已被 10-31 真机证伪**：运行镜像的菜单数据页从
nflasha5 WBI 恢复，盘上数据补丁不生效（见下）。

**2026-10-31 真机验证更新**（详见 docs/02 §5A 的 WBI 定案）：

* `(0x02CF<<16)|BKID` 备份键格式**实证成立**：`backup_key_probe.py` 实测
  0x02CF 银行 8/8 键存在且值合理（RELEASE_WO_LENS=00、RELEASE_WO_CARD=00、
  GAMMA_STILL0=00、CUSTOM_KEY_AF_ON=5d030000(=861)、SILENT_MODE=01）。
* **接线截获键定案**：接管行借用供体描述符（行 6 = gamma-still0，行 7 =
  custom-key-af-on），确认写入的存储键 = **0x02CF0543 / 0x02CF0439**——
  已写入 `profiles/csnd-wiring.json`，模块/门桩已用真实键重建并全部通过。
* **菜单显示路线证伪**：menu-patch-04 装机 + 拔电池冷启动 → 菜单零变化
  （盘上 appFw 读回 92ec4b6f ✓）——运行镜像的 RELRO 数据页（菜单结构所在）
  从 nflasha5 WBI 恢复，盘上数据补丁不进入运行镜像。菜单显示需改 WBI
  （docs/02 §5A）。**接线跳板不受影响**：.text 代码页是文件映射（10-29 拔电池
  实验已证 r-xp 段保留补丁字节），截获逻辑按设计生效。
* 确认调用点 (VA, 寄存器) 仍需真机断点：键过滤（0x02CF0543）下对 0x33A0xxx
  包装断点，接管行确认一次即命中。

### 5.5 预览与槽位界面的里程碑

* **预览**：门铃管道已实现（跳板 B → `/tmp/csnd.preview`）；出声需要钩子侧
  常驻消费者（clone 线程，CSND_PREVIEW_WATCHER 标志位，默认关）——真机
  验证线程与音频子系统并发是 v2 里程碑。QEMU M5（a9m3-qemu）已有完整的
  试听实现可作为行为参照。
* **导入/编辑槽位列表**：真机 UI 需要固件自身渲染器的子屏控制器（gui.so 层
  未逆向）；QEMU M5 的 `csui.c` 已实现同规格界面（表头、空槽直进媒体卡、
  删除/清空）并通过 45+36 项验收——真机化沿用其状态机。`wav_import.py`
  与 `sound_slots.py` 定义了两端共用的数据契约。

### 5.6 SSH 调试通道（2026-10-31 定案：全链路可用）

用于「确认写库实测」、gui.so（实为 appFw.so 内菜单代码）排查与冷启动测量的
常驻 root shell。**已建立并在真机验证：`exec_command` 真实执行命令。**

**部署栈**（USB jiritsu worker 引导 → SSH 内完成收尾）：

| 组件 | 结果 |
|---|---|
| `/etc/ssh/sshd_config.custom`（vfat，持久） | ✓ 读回逐字节一致 |
| 主机密钥 `/usr/lib/ssh_host_ecdsa_key`（ext2，0600，227 B） | ✓ mode/内容双验证 |
| `/etc/ssh/authorized_keys` + `AuthorizedKeysFile`（持久） | ✓ 密钥登录实测 |
| 私钥 `/home/hanly/.ssh/a9m3_ed25519`（本地） | ✓ `ssh-channel/ssh_a9m3.py` 密钥优先、密码回退 |
| `killall sshd` 重启链（csnd_sshd_start worker / SSH 内 nohup） | ✓ |

**根因一：`MaxSessions 0`。** 原厂 sshd 只作 PTP-over-SSH 隧道端点
（`PermitOpen localhost:15740 …`），配置沿袭 `MaxSessions 0` → OpenSSH
`session_new()` 恒 NULL → 每条 session 通道以 `SSH2_OPEN_CONNECT_FAILED`
（"Connect failed"）拒绝。相机日志实锤：`Accepted password for root` 之后
紧跟 `no more sessions`。认证与会话分属两条路径，故「认证成功、会话必败」。

**根因二：vfat 主机键 0644。** `/etc`（nflasha10 vfat）文件恒 0644，
OpenSSH 拒载（`UNPROTECTED PRIVATE KEY FILE` → `no hostkeys available`）。
而 `/usr`（nflasha15 ext2）上 0600 安装 worker 实际早已成功
（`/usr/lib/ssh_host_ecdsa_key`，mode/内容双验证）——上一轮 config-edit
并非失败而是被误判（相机忙警告 → 退出码假阴性），它写入的 HostKey 指向
一直有效。配置定案：`HostKey /usr/lib/ssh_host_ecdsa_key` + `MaxSessions 10`。

**工程教训**：(a) USB 会话关闭后相机离线重枚举约 2 s，紧接的 runner 会
撞上 `需要且只能連接一台目標相機` —— `ssh-channel/ssh_fix_sessions.py` 先轮询设备
稳定；(b) 成功判定看拉回的 result 文件，不看退出码；(c) vfat 文件无尾
换行时 `>>` 追加会粘行，sshd 解析该行非法但旧守护进程仍存活并继续服务
（`Bind: address in use`），必须以日志为准确认「谁在服务」。

**解锁成果**：真机 `/usr/lib/appFw.so`（97,216,960 B，aarch64 DYN）已拉取
（`output/appFw-from-camera.so`，sha256 `4cb9721f…` 与装机读回一致，即
含 boot-init/sshd 补丁的现役镜像）。已知菜单常量在真机二进制内对齐：
PT_LOAD va 0x0/0x4989158，屏幕记录 0x49B2270 → 文件 0x49A2270，表 A
0x4991548 → 0x4981548，BKID 字符串（RELEASE_WO_LENS/SILENT_MODE）在位。
目标 2 行 7（导入快门声音）的 gui 层隐藏条件逆向从此有真二进制可用
（此前固件更新包内无此文件）。主应用进程为 `im.elf`（appFw.so 由其加载）。

**复盘追记（同日晚些）**：密钥认证最初从未真正生效——22 条
`Failed publickey`、0 条 `Accepted publickey`，此前所有 "KEY-AUTH-OK" 都是
`ssh_a9m3.py` 密码回退的假象。另两个根因：(a) 相机 busybox **没有
`killall`**，所有 shell 侧重启都是静默空操作，USB 时代启动的旧守护进程
一直霸占 :22；(b) OpenSSH re-exec 把**启动时刻打开的配置文件 FD** 传给每个
连接子进程（日志标签 `reprocess config`），运行中的守护进程永远看不到磁盘
配置修改——端口 2222/2223 的新鲜实例以同样配置全部接受密钥，实锤。
处置：`csnd_sshd_start` worker 升级 v2（C 级 /proc 扫描 kill + 3 s 端口
释放等待 + **argv[0] 必须绝对路径**——相对路径的 execve 会让 sshd 在
`-E` 日志打开前静默死亡），`ssh_a9m3.py` 回退改为响铃警告，
`ssh_setup_keys.py` 重启改为显式 PID。**终态（同日）**：worker v2 重启后
纯密钥登录成功，服务端日志 `Accepted publickey for root … ED25519
SHA256:/6rNEhVWog…`（第 1193 行）——密钥认证真实验证通过。
完整方法与脚本见 `ssh-channel/`（README 含全部教训）。

## 6. 验收记录

| 验收 | 结果 |
|---|---|
| 钩子真机运行（格式检查/分配/传输/比对/kind 注册） | `status=0, phase=10`（2026-10-28，运行时注册） |
| 启动桩冷启动 | ✗ 被 `/tmp_wbshd` 镜像绕过（2026-10-29 拔电池实验）—— 注入点待改 .text |
| 菜单文字/行显示 | 真机显示过（10-29），因"选择写旧设置"风险回滚 |
| `make_click.py` 四音色 | 4 × 2,944 B，离线合成 |
| `wav_import.py` validate/convert | click-A.wav → 2,944 B，与出厂载荷逐字节一致 |
| `sound_slots.py` init/import/select/status/clear | 烟雾测试通过 |
| `verify_a9m3_sound_boot_offline.py` | 34+6+14=54 项离线检查（含 v3 槽位/接线/门桩） |
| **菜单行 6 真机显示（WBI3 标记方案）** | ✓ 2026-10-31 实测 |
| **接线确认写库实证** | 键 0x02CF0543/0x02CF0439 已定案；装机后确认即实测 |
| `build_csnd_wiring.py compile` | Unicorn 逻辑验收 12/12 PASS |
| `build_csnd_wiring.py selftest` | 门桩执行 3/3 PASS |
| **SSH root shell（WiFi，密钥认证）** | ✓ 2026-10-31 `exec_command` 实测出命令 |

## 7. 与 A7M4 路线的对照

| | A7M4（Erlla） | A9M3（本仓库） |
|---|---|---|
| 播放接入 | CP 租约状态机（CLAIM/BIND/PREPARE/COPY/COMMIT） | kind 注册 + AP/CP 缓冲传输（已真机验证） |
| 菜单 | 私有 mid 1592/1595 + 回调（完整实现） | 行接管（数据显示就绪，接线待做） |
| 持久化 | `/setting/csnd/settings.bin` 双备份 | `/setting/csnd/` 槽位库（同目录，格式见 §3） |
| 导入 | SD `PRIVATE/M4ROOT/GENERAL/SOUNDS/` | SD `/Private/Sony/PRO/Sound`（WAV 过滤） |
| 音频格式 | Q24 FIR → 24 kHz f0 块 | filter-0 块（24 kHz，同族格式） |
