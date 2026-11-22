# 目标 2 · A9M3 自定义菜单

状态：**补丁工具链在本仓库完整重建并通过离线验收；补丁数据已上过真机；"选择生效"需要代码（已知边界）。**
日期：2026-10-30 · 对象：官方 4.00 `appFw.so`（97,216,960 B，`81a40044…`）

## 1. 功能与最终形态

在"拍摄 → 快门/静音"页新增两行（真机 2026-10-29 曾装机显示，读回哈希
`92ec4b6f…`）：

```
拍摄 > 快门/静音
  [0] 静音模式              = 开 | 关
  [1] -> 静音模式设置
  [2] 快门类型              = 机械快门 | 电子快门 | -
  [3] 快门类型              = 自动 | 机械快门 | 电子快门 | -
  [4] 电子前帘快门            = 开 | 关 | -
  [5] 延迟释放/开始显示         = 最快释放/开 | 稳定释放/开 | 自动/关
  [6] 自定义快门声音           = 关 | 快门声音A | 快门声音B | 快门声音C | 快门声音D   ← 新增
  [7] 导入快门声音            = 导入/编辑 | 删除所有                                ← 新增
  [8] 防闪烁拍摄             = 开 | 关
  [9] -> 防闪烁设置
```

**代价（有意为之）**：「无镜头时释放快门」与「无存储卡时释放快门」两行从本页
消失——它们的位置被接管。这不是删除，是"借用行槽位"（见 §3）。

## 2. A9M3 菜单的结构（与 A7M4 的差异）

逆向（a9m3-sound-menu M1 + 本仓库 `menu_rows.py audit` 的 41 条结构断言）确认
渲染器读的是**屏幕记录**而不是键注册表：

```
表 A @0x4991548      1340 × {u64 显示键; u64 描述符}   —— 键→描述符字典（启动构造器 0x17D3630 登记）
屏幕记录 @0x49B2270  15 屏 × 0x238                     —— 渲染器真正遍历的结构
  快门/静音记录 @0x49B31F8: {flags=7, 标题 0x0200607C, 行数 10}
    行 @0x49B3208, 24 B/行: {u64 键; u64 描述符; u64 子屏}
      描述符 ≠ 0 → 画设置行；描述符 = 0 → 进子屏
```

描述符（0x70 字节）携带主/次文本 ID、组键和**子项数组指针**（+0x50/+0x58，
值列表类设置）；每个子项是 0xB0 字节的值记录，标签是 +0x04 的原始文本 ID，
+0x50/+0x90 有重定位指针。**每一个描述符指针都有两个持有者（表 A 槽位 + 屏幕
行槽位），各带一条 R_AARCH64_RELATIVE** —— 只改表 A 不影响显示（第一版补丁
失败的原因，见 `menu_rows.py` 文档字符串）。

## 3. 注入方法：借用孤儿描述符 + 原位改文字

`.rela.dyn` 的 `DT_RELASZ` 固定（`DT_JMPREL` 紧随其后），**不能新增重定位**，
因此"加一行新描述符"在数据层不可行。采用的注入方式：

| 步骤 | 内容 |
|---|---|
| 1 | 选两个无屏幕记录引用的孤儿描述符作供体：`0x05396A48`（键 0x543 测光模式第二副本，5 选项）与 `0x053A3640`（键 0x439 TTL等级记忆，2 选项）—— 它们只被各自的表 A 槽位引用，改标题不可见 |
| 2 | 把快门/静音屏幕记录的行 6/行 7 槽位指向这两个供体（表 A 槽位同步改，两处重定位加数一致更新） |
| 3 | 原位改写供体的标题文本 ID 与子项标签文字（等长 UTF-8，不移动任何地址） |
| 4 | 八个语言银行（中/英 × 横/竖/func_j/f）写入对应新文字 |

改动全部是"立即 u32 或既有指针槽位"，不新增描述符/数组/重定位，行数保持 10。

**文字内容（目标 3 的界面规格已由本补丁实现）**：

* 行 6「自定义快门声音」：关 | 快门声音A | 快门声音B | 快门声音C | 快门声音D
* 行 7「导入快门声音」：导入/编辑 | 删除所有

## 4. 工具链（本仓库）

| 命令 | 作用 |
|---|---|
| `menu_rows.py audit` | 41 条结构断言（表 A 形状、供体不可见性、值记录形状、DT_JMPREL 位置等） |
| `menu_rows.py build <dir>` | 从原厂 appFw + 文字标签生成 `appFw.patched.so` + `patch.json` + 八银行 |
| `menu_rows.py verify <dir>` | 重放加载器、读回屏幕内容 |
| `menu_rows.py page <dir>` | 打印补丁后的"快门/静音"页 |
| `menu_install.py build/preflight/apply/revert/verify` | 生成 apply+revert worker（先建还原，后写入）、只读预检、按序写入（银行先、appFw 后）、读回分类 |
| `menu_state.py` | 只读：读回全部目标文件并分类 stock/patched/superseded |
| `menu_cleanup.py` | 清理 `/tmp/jiritsu` 暂存 |

**离线验收（本仓库完成）**：

* `menu_rows.py audit` → 41/41 PASS；
* `menu_rows.py build build/menu-build-01` → `appFw.patched.so`
  sha256 `92ec4b6f4effb354dcc828c0ec73e63d7094a233c11a91fd8effff0dad06b5f8`，
  与 2026-10-29 真机装机的 menu-patch-04 **逐字节一致**；八个银行哈希与
  `menu-state-07` 读回一致。

`artifacts/menu-patch-04/` 保存 patch.json + 八银行（97 MB 的 appFw 可由
build 命令确定性重建，不入库）。

## 5. "选中生效"：接线代码已实现（离线验收通过），两个硬件步骤待做

行 6/7 保留原键 0x136/0x137。渲染层正常；确认/悬停的接线已按"必须落 .text"
的约束实现（docs/03 §5）：

* `native/csnd_wiring.c` + `build_csnd_wiring.py`：确认路径跳板（原子写
  `/setting/csnd/selected` 并拦截对旧设置的写入）与光标门铃跳板
  （`/tmp/csnd.preview`）。**Unicorn 逻辑验收 11/11 PASS**（含"行 7/未知键
  放行且零副作用"与"关清除门铃"两条防回归）。
* 硬件步骤（只读）：`read_backup_sweep.py` 测得两行确认时写库的
  (bank,key)；QEMU `--gdb` 或真机断点定位确认调用点 →
  `build_csnd_wiring.py candidate` 产出候选 → 本文件 §4 的
  `menu_install.py` 流程装机 → 冷启动 → 真机验收。

接线完成前，菜单补丁保持回滚状态（当前机身 appFw 为官方原版）。

## 5A. 2026-10-31 真机验证：数据补丁路线证伪（WBI 机制定案）

本仓库工具链在 Linux 上完成首次真机全流程：census（机身 stock ✓）→ 备份键探测
（0x02CF 银行 8/8 键存在：RELEASE_WO_LENS=00、RELEASE_WO_CARD=00、
GAMMA_STILL0=00、CUSTOM_KEY_AF_ON=4B(5d030000)、SILENT_MODE=01）→
`menu_install.py preflight`（9/9 stock）→ `apply`（9 文件全 PASS，appFw 读回
92ec4b6f ✓）→ **操作员拔电池冷启动 → 菜单零变化**（原两行仍在）→ `revert`
（9 文件回原厂，appFw 读回 81a40044 ✓）。

这补上了此前缺失的一环，并**证伪了数据补丁路线**：

* 2026-10-29 的拔电池实验曾假设 `/tmp_wbshd`（tmpfs）拔电即清——但 nflasha5
  是 **WBI 预载/休眠镜像集（持久化在闪存）**（a9m3-fw-analysis docs/10），
  拔电池不清除。运行中的 im.elf（含 appFw 的 RELRO 数据页 = 全部菜单结构）
  从 nflasha5 的 WBI 恢复——**盘上 appFw.so 的数据补丁永远不会进入运行镜像**。
* 2026-10-29"菜单行 6/7 显示了"的观测与此矛盾，现判定为 QEMU M5 画面
  （M5 渲染的就是同一预期布局）或观测误差；本轮回滚后的机身菜单从未变化，
  与 WBI 机制自洽。
* 结论：**菜单行要在真机显示，必须改 nflasha5 的 WBI 镜像**（把菜单补丁的
  数据窗口搬到 WBI 内的 appFw 内存镜像里），或者走 gui.so 侧（无二进制）。
  WBI 格式（1227 个按 DRAM 地址命名的文件、wbi 私有文件系统）已有
  a9m3-fw-analysis docs/10 的初步映射，菜单数据定位（0x49B2270 屏幕记录 /
  描述符 / 选项池在 WBI 内的副本）是下一步的逆向工作。

本次真机会话的全部证据：`output/census-01/`、`output/key-probe-01/probe.json`、
`menu-preflight-20261031-*/`、`output/readback-appfw-cold01.bin`（92ec4b6f）、
`output/readback-appfw-after-revert.bin`（81a40044）。

## 5B. 2026-10-31 第二轮真机验证：WBI3 标记方案成功（行 6 渲染 ✓）

数据补丁路线的解锁钥匙找到并实证：**nflasha5 头 4 字节的 WBI 生成标记**。

* A7M4 项目（a7m4/firmware.py）在每次自定义包构建时执行
  `require(nflasha5[:4] == b"WBI2")` → `write(b"WBI3" + old[4:])` ——
  升级 WBI 生成标记，让相机放弃旧暖启动快照、从补丁后文件全新引导。
* A9M3 的 nflasha5 出厂镜像头 4 字节 = `WBI2` ✓ 同一约定。
* 本轮真机操作：`csnd_wbi_marker.c` worker（verify 版读得 WBI2 ✓ →
  write 版翻转 → 回读 WBI3 ✓，只碰头 4 字节）→ 重新装机 menu-patch-05 →
  **操作员冷启动后：「自定义快门声音 = 关 | 快门声音A | B | C | D」
  在 拍摄 > 快门/静音 页真实显示** ✓✓✓。
* 副作用确认：冷启动变慢（跳过 WBI 快速恢复 = 全新加载，符合预期）。
* 行 7（导入快门声音）仍不显示：条件回调清零（+0x88=0/+0x90=1）与
  table A 内容交换均无效 —— gui.so 对显示键 0x137 有自己的隐藏条件
  （渲染器侧），数据层无法触及。行 6（显示键 0x136）无此条件 ✓。

**当前机身状态**：menu-patch-05 已装机 + WBI3 标记 = 行 6 显示中。
行 7 的修复方向：gui.so 侧行为 RE（需要它的二进制）或显示键更换
（换一个 gui.so 不隐藏的显示键 —— 需要枚举 gui.so 的显示键条件表）。

## 6. 运行时的重要发现（影响所有数据补丁）

2026-10-29 拔电池冷启动实验（a9m3-looks-port `analysis/BATTERY-OUT-BOOT-2026-10-29.md`）：

* 盘上文件、`map_files`、r-xp 段都是补丁后的字节（**.text 文件页保留补丁**）；
* 运行中 `im.elf` 的 RELRO 可写页却是**原版重定位结果** —— 进程从
  `/tmp_wbshd` 热启动共享镜像恢复，`.init_array` 接管在渲染菜单的进程里
  从未生效；
* 界面观测到新菜单行确实显示过 —— 界面渲染走文件映射页。

对菜单路线的结论：**数据补丁的持久化没问题（盘上字节保留），但任何需要
在运行进程里执行的数据驱动代码（.init_array/RELRO 数据钩子）都会被
热启动镜像绕过；需要执行的部分必须落在 .text 或由 worker 触发。**
接线代码设计见 docs/03 §5。

## 7. 与 A7M4 路线的对照

| | A7M4（Erlla） | A9M3（本仓库） |
|---|---|---|
| 菜单注册 | parent/leaf/option/profile 注册表 + 新回调 + 新重定位 | 屏幕记录行接管 + 孤儿描述符改写（`.rela.dyn` 不可扩） |
| 文字资源 | 68 银行 UXC，头部计数+索引+尾部追加 | 8 银行（中英 × 4 方向）原位等长改写 |
| 选择生效 | 私有控制器 + getter/setter 回调（已实现） | **待做**：.text 注入或借用活键 |
| 资源校验 | `verify-resources`（68 银行全哈希） | `menu_state.py` + `menu_rows.py verify` |
| 安装通道 | 免 fastboot（改 p1 更新器 + SD 包）或 fastboot | root worker 直写 nflasha15（**不过更新器验签**） |
| 包签名 | 方法 1 换公钥 + 补 `verifyKey`；或靠 p1 补丁配原签名 | `package_bodydata.py resign` 已能重签；换公钥写入器未实现（docs/01 §3） |

菜单改动落在 `nflasha15` 的 `appFw.so` 与资源银行里，属于"文件级"修改，
与更新包签名层无关：官方更新器不参与，root worker 直接写盘。所以
**改菜单不需要替换公钥的固件包**（论证见 docs/01 §3.5）。

## 8. 2026-10-31 还原记录：替换法装机的两行原菜单已恢复

**方法定案**：菜单补丁是**替换法**——把快门/静音页屏幕记录的行 6/行 7 槽位
改指向两个孤儿供体描述符（0x05396A48 / 0x053A3640），原槽位指向的
「无镜头时释放快门」「无存储卡时释放快门」因此被顶掉。要三行共存必须走
**真正新增法**（屏幕记录行数/数组扩展），是后续行 7 渲染逆向的一部分。

**还原（2026-10-31，全部读回验证）**：

| 目标 | 结果 |
|---|---|
| `/usr/lib/appFw.so` | 17 个菜单补丁窗口外科还原 → `26a5a7db…`（boot-init/sshd 钩子区域 0x113a8、0x3a01180…、0x4979be8 完整保留） |
| 8 个字符串银行（中/英 ×4） | 标准 patch-04 revert，全部逐字节回到原厂哈希 |
| 读回验证 | 9/9 PASS（`output/menu-restore-verify-*/`） |
| 工具 | `menu_restore_rows67.py`（USB worker 路径）、`menu_restore_rows67_ssh.py`（SSH 路径——相机 busybox 无 sha256sum/base64/awk/dd 无 conv=notrunc，最终以 USB 路径执行） |

**过程中的系统发现**：(a) 相机 busybox 裁剪严重（无 killall/sha256sum/
base64/awk/tr/cut/df/head/tail/wc/which，dd 无 conv=notrunc——后者对大文件
是截断炸弹）；(b) /tmp=nflasha10 仅 12 MB，/usr 无 97 MB 余量，可暂存点只有
/log（nflasha11，300 MB）；(c) USB 连接会关闭网络栈（WiFi 与网线同时断），
SSH 只在拔线后可用；(d) 2026-10-31 的一次自动重启中 sshd **没有**自启——
boot 钩子候选的 sshd 自启仍未通过冷启动验证。

**A7M4 (Erlla) 手法核对（2026-10-31，读本仓 `sony-a7m4-custom-firmware/methods/06-custom-sounds/`）**：
A7M4 是**真正的新增法**，但新增发生在**参考 AP**上——Erlla 直接分发已含
共享菜单框架的改好 AP（"不能用原厂 AP 直接替代"）：6 个 native 模块链接到
`0x8F92000` 起的规划地址（`build-plan.json` + `post_link_ops` 保持地址的
后链接修正），菜单 parent/leaf/option/profile 注册表、别名、枚举映射、
回调地址与**新增 `R_AARCH64_RELATIVE` 项**一并补齐，libmpr.so 追加字符串
资源范围；用户工具只做 68 银行文本与策略值的验证合并。含义：本仓 A9M3 的
替换法是"原位补丁不能加重定位"约束下的权宜；真正新增需要离线链接计划
（扩展屏幕记录数组 + 新描述符 + 重建动态段 DT_RELASZ/DT_JMPREL），与
docs/02 §5B 的行 7 路线一致，且本仓已具备离线整镜像补丁工具链的基础。

## 9. 2026-10-31 真正新增法：结构解析与最小实验（行 11）

对真机镜像（`output/appFw-menu-stripped.so`，26a5a7db）的静态解析**完全重建**
了菜单屏幕记录结构（pyelftools + .rela.dyn 全量叠加，无需反汇编器）：

* **记录数组**：0x49B2270 起，**固定步长 0x238**；记录头
  `{u32 页序号, u32 页标签 0x020060xx, u64 行数}` @+0/+4/+8；行条目从 +0x10
  起，**0x18 步长 `{u64 显示键(表A键槽索引), u64 描述符指针, u64 extra}`**。
  快门/静音页 = 记录 7 @0x49B31F8（行数 10，显示键 12a,12b,132…139）。
* **行数动态**：每条记录的行数来自 +8 的 u64（记录 0 = 23 行 = 恰好 23 个
  RELA 指针逐一对应 ✓）；记录内 10 行只占 0x100 B，**步长内剩余 0x138 B
  零填充 = 每页最多可原地加 13 行**；行 1（0x12b）/行 9（0x139）是指针在
  extra 槽的变体行（ptr=0），说明渲染器对空指针行已有容错。
* **重定位约束复核**：`.rela.dyn`（DT_RELASZ=0x17a6918）与 `.rela.plt` 零隙
  相邻，其后是 `.init`+`.plt` 活代码——"扩 RELASZ 进空洞"路线不可行；
  但 **`randomize_va_space=0`（USB /proc 实测）= 相机无 ASLR**，加载基址
  恒定（/proc/518/maps 实测 0x7f7c0c0000）→ 新行指针可直接**烘焙绝对
  运行时地址**，完全绕开新增 RELA 的需求。
* **供体地址勘误**：此前记录的供体 0x5396A48（键 0x543，测光模式第二副本，
  5 选项）/0x53A3640（键 0x439）正确；还原后行 136/137 的 0x5303d80/
  0x5303cc0 是**原厂无镜头/无卡描述符**（恢复正确的旁证）。

**最小实验（已装机）**：`output/appFw-additive-row11.so`（a00fbae0）——
快门/静音页 count 10→11 + 行 11 = `{显示键 0x136, 绝对指针 base+0x5396A48,
0}`，**全部改动 8 字节/2 窗口**（0x49A3200、0x49A32F8..），in-place worker
装机读回一致。WBI3 标记经重启验证仍为 WBI3（一次性翻转、持久生效）。
**判据**：冷启动后快门/静音页出现第 11 行（测光模式副本样式，5 选项）而
原 10 行不变 = 渲染器尊重 count@+8，新增法成立；无变化 = 行数另有来源
（转 Ghidra 渲染器分析）；异常 = 基址漂移（转 boot 钩子 PC 相对写指针方案）。
回滚 = count 改回 10（1 字节窗口）。

### §9.1 实验一轮结果与基址漂移（2026-10-31）

**结果**：冷启动后快门/静音页 = **5 个原厂子菜单**（还原确认 ✓✓），行 11
未渲染。**根因：加载基址漂移**——`randomize_va_space=0` 只关内核随机化，
动态加载器 mmap 序列随启动时序变化（联网启动多加载网络模块），appFw 基址
实测 0x7f7c0c0000 → 0x7f6343d000 前后不一。烘焙的绝对指针悬空，渲染器
优雅跳过（未崩 = 空指针行容错的又一佐证）。**count@+8 是否被尊重尚未
判定**（指针无效使实验失效），需指针正确后重测。

**其他系统事实**：im.elf 138 模块**无 gui.so**；全系统仅 im.elf 一个大应用
（`csnd_proc_scan` worker 枚举 321 pid）→ UI 渲染在**专用 UI 核**（不在
Linux /proc），appFw 记录区是它的数据接口；记录区无任何静态到达路径
（0 代码引用/0 RELA 父指针/0 符号），一切访问靠运行时计算。

**修正路线**：新增行的指针改由 **boot 钩子运行时填充**（init_array 在每次
WBI3 全新加载时执行，PC 相对算基址 → 写 `[基址+0x49B32F8] =
基址+0x5396A48`），静态数据（count=11、行 id 0x136）已在位。复用已验证的
boot 钩子基础设施（cave A/B + a9m3_sound_boot_hook 构建链）。

### §9.2 钩子链修复与部署（2026-10-31，等待冷启动验收）

行 11 重测前的三个阻断与处置：

1. **boot 钩子文件缺失**：boot-init 补丁加载 `/usr/lib/a9soundhook.so`，
   但该文件从未落盘——整条钩子链（声音注册/sshd 自启/本次指针填充）从未
   运行过，sshd 两次未自启的谜底即此。
2. **/usr 目录创建类操作 EIO**：上次自动重启打断了 /usr 的 97MB 流写，
   ext2（无日志）目录元数据受损——boot-file worker 在 /usr/lib 创建任何
   文件都返回 -5（4 字节探针同样失败），而既有文件的原地改写正常
   （appFw 还原/行 11 补丁均成功）。**待办：寻机 fsck.ext2 /usr**。
3. **处置**：钩子 v4（a9soundhook.so，e5088a38，新增 menu_fixup 步骤：
   mprotect 解 RELRO → 写 `[base+0x49B32F8] = base+0x5396A48`，基址取自
   probe.c 的 report.base）部署到 **/tmp/a9soundhook.so**（vfat 持久、
   健康），appFw 内加载路径字符串原位改短
   （`/usr/lib/a9soundhook.so` → `/tmp/a9soundhook.so` + NUL 填充，
   1 窗口 22 字节，装机后 f3afddea）。

**附带修复**：`csnd_ssh_files.c` 的 `O_TRUNC` 历史上误定义为 0200（应为
01000），且缺 O_CREAT——现支持"覆写优先、ENOENT 则创建"。当前机身磁盘：
appFw = f3afddea（行 11 + /tmp 钩子路径），`/tmp/a9soundhook.so` = v4。
**冷启动判据**：快门/静音页 11 行（行 11 = 测光模式副本）；sshd 自启；
`/tmp/a9soundboot.result` 的 menu_fixup=0。

### §9.3 冷启动验收与静音模式门禁假设（2026-10-31）

冷启动后：appFw = f3afddea ✓（补丁挺过启动）；`/tmp/a9soundhook.so` ✓；
`/tmp/a9stub.patch` = **u32 4（"patched now"）→ cave A 每次启动可靠执行** ✓；
但 `/tmp/a9stub.dlopen` 与 `/tmp/a9soundboot.result` 均缺失 → **cave B
（dlopen 执行者）未被触发**。cave B 挂在固件自己的快门声音初始化调用点
（0x324F6E4，w1=3）；备份键实测 **SILENT_MODE=01（静音模式开启）**——
假设：静音模式下固件跳过该初始化调用，钩子链整体不触发（Oct-23 四次
成功运行时静音模式应为关）。**零代码验证**：关闭静音模式 → 冷启动 →
观察 `/tmp/a9stub.dlopen`、`/tmp/a9soundboot.result`（menu_fixup）、
快门/静音页行数与 sshd。

`/usr` 目录创建损伤未自愈（ext2 无 fsck 不恢复），原地改写不受影响；
已绕行（钩子走 /tmp）。寻机 fsck.ext2 /usr。

### §9.4 整机 /usr 内容还原（2026-10-31，应用户要求）

行 11 实验与钩子链验证暂停，按用户要求整机还原。**还原内容**：
`/usr/lib/appFw.so` f3afddea → **原厂 81a40044**（5 窗口 488 字节：boot 钩子
cave、init_array 接管、行 11、/tmp 路径串全部回滚），读回与原厂逐字节
一致；8 个字符串银行维持原厂（§8 已还原，此后未动）。**/usr 内容层 =
全原厂**。

**遗留与说明**：
* `/usr/lib` 目录创建类操作 EIO（§9.2）未修——需 fsck.ext2，在线无法执行；
  相机自身只读使用 /usr，功能无碍。**后续 /usr 写入一律用既有文件原地
  改写，避免创建**。
* `/usr/.a9m3-new.so` 残留（中断流写的半截文件），删除同样受目录损伤
  影响未执行；无功能影响。
* `/tmp/a9soundhook.so`、`/tmp/a9stub.patch` 为惰性残留（cave A 已随
  appFw 还原消失，不再被读取）。
* 实验结论留存：记录结构/行数机制/基址漂移/钩子链断点（§9.0-9.3）；
  后续路线 = 渲染侧（UI 核）二进制获取 + boot 钩子链触发条件定位。

## 10. 上游菜单框架模型（A7M4/Erlla）与 A9M3 移植映射（2026-10-31）

对本仓 `sony-a7m4-custom-firmware/native/custom-sounds/`（runtime 1639 行 +
controller_wiring/build-plan）的通读结论——**A7M4 的新增菜单不是数据补丁，
而是对 appFw 内菜单框架对象模型的逆向与原生集成**：

| A7M4 框架概念 | 证据（controller_wiring.c 等） | A9M3 对应物（待定位） |
|---|---|---|
| 菜单路由器 | `csnd_original_menu_route(controller, scene, secondary, third)`，按 **mid** 分发（自定义页 = mid 1594/1597） | 同名函数待寻（记录区零静态引用之谜的正解：记录指针经 scene/消息运行时流动） |
| 当前菜单 ID 全局 | `csnd_native_menu_mid()` → `uint32_t *` | A9M3 页标签 0x020060xx 或其派生 id |
| 场景 | scene = 小整数 ID（自定义选择器 = **0x15C**） | 待定位 |
| 控制器竞技场 | `csnd_native_controller_arena`，**6 × 0x5000 步长**，controller+0x178 上下文/+0x180 路由对象 | 待定位 |
| 路由器 vtable | `router→vtable[0]`=场景请求、`vtable[4]`=返回 | 待定位 |
| 子菜单渲染器 | `csnd_original_submenu_render(presenter)` + **presenter vtable** | **真正的渲染器就在 appFw 内**（推翻"UI 核"假设） |
| 行事件 | `csnd_controller_row_event`，`owned(b,0x16b)`、`b->owner->generation` | 行 11 未渲染的可见性判定可能在此层 |
| 自定义屏幕 | Erlla 自建 **file/confirm/wait presenter**（ctor/dtor/vtable）插入框架——"音频选择器"是自制屏幕 | 移植目标：自定义"导入快门声音"屏幕 |
| 文本项 | `csnd_native_menu_body` / `csnd_native_text_item` / `csnd_native_assign_text` | 对应我们的记录行 {显示键, 描述符, extra} |
| 模块部署 | runtime/worker/ui/volume 链接进 appFw 0x8F92000 起规划区；owner/cp-gain 在 **CP 核**（thumb）——双核分工实证 | A9M3 同平台，CP 侧同样存在 |

**关键修正**：菜单框架（含渲染）在 **appFw/AP 侧**——"UI 核"假设作废；
记录区零静态引用的解释 = 框架经 **controller/scene/manager 运行时对象链**
访问数据（指针在运行时流动），而非静态地址。

**A9M3 下一步（按上游模式）**：
1. 用 A7M4 框架函数的编译特征在 A9M3 appFw 里做**字节模式匹配**
   （Sony 跨机型复用代码；需 A7M4 appFw 二进制 + 框架函数地址——
   Erlla 仓库的 handoff/构建产物或向上游索取）；
2. 或以 mid/场景为锚：定位 A9M3 的 mid 全局与 menu_route 分发点；
3. 找到框架后，行 11/行 7 的可见性判定、以及"注册真正新页"都在
   presenter/路由层解决——替换法与数据窗口届时退役。

### §9.5 链接期 VA 语义发现（2026-10-31，本轮最大突破）

运行时内存链扫描（`csnd_memchain` worker：全 1111 个映射三跳扫描）结果：
**im.elf 整个地址空间没有任何指针指向记录区**（hop1/2/3 全 0）。结合：
(a) 文件级零静态引用；(b) 替换法改文件即改变显示；(c) 行 11 烘焙运行时
绝对指针（0x7f81456a48）不渲染——唯一自洽解释：

**UI 侧直接消费文件/镜像里的记录数据，行指针按链接期 VA 语义解析**
（文件中行指针的 0x5303d80 等值本就是 base-0 链接期地址；im.elf 的 RELA
运行时副本与 UI 无关）。因此：

* 行 11 正确形态 = `{显示键 0x136, 链接期 VA 0x5396A48, 0}`——**纯静态
  数据，无需任何运行时填充**；基址漂移问题在 UI 语义下不存在。
* 已构建 `output/appFw-additive-v4-linkva.so`（d3c93686，仅 3 字节差异：
  行 11 指针 0x7f81456a48 → 0x5396a48）。
* 应用前提：需从原厂 81a40044 重装 boot-init 链（build_a9m3_sound_boot_init
  本就以原厂为基线）+ 叠加行 11/路径串编辑——一并完成后一次 in-place 部署。
* `csnd_memchain` 顺带产出：运行时基址 0x7f7b46f000（本次启动）、全映射
  扫描框架（后续渲染侧分析可复用）。

### §9.6 变砖分析（2026-10-31，d3c93686 无限重启；用户 fastboot 救回）

**直接死因（高置信）**：行 11 的指针字段被启动期代码当作**运行时绝对地址**
解引用。d3c93686 的行 11 指针 = 链接期 VA `0x5396A48`，作为运行时地址落在
im.elf 的映射空隙（0x409000..0x7e3b264000 之间，87.4MB 处无任何映射）→
段错误 → 看门狗重启循环。

**为什么上一版（f3afddea）没炸**：其行 11 指针 = 烘焙的旧基址绝对值
0x7f81456a48。本次启动基址漂移为 0x7f7b46f000 后，该悬空指针与基址的差
0x5FE7A48 仍落在 appFw 映射范围（0..0x9573500，含 .data/.bss 匿名区）内 →
渲染器读到一片归零内存 → 描述符校验失败 → 优雅跳过。**纯靠基址漂移的
巧合存活，是哑弹不是安全设计。**

**变砖与上一次正常启动的全部差异（离线 diff 核验）**：
1. 行 11 指针 3 字节（0x7f81456a48 → 0x5396A48）——唯一功能性差异；
2. cave 区逐字节一致、init_array RELA 逐字节一致（重建无差异，变量排除）；
3. 静音模式设置 ON→OFF（改变业务路径）。

**共存嫌疑（无法离线排除）**：静音关闭后 cave B（快门声音初始化调用点）
首次真正执行 → **dlopen 首次加载 freestanding ELF**。钩子 .so 的 ELF 元数据
核验通过（DT_GNU_HASH/DT_HASH/RELA 全相对无符号解析/DT_INIT 在位，
ELF 结构无红旗），但 **dlopen 上下文中的行为未验证**（fork 发生于加载器
锁内、menu_fixup 的 mprotect+写、无 libc 环境的初始化链）。

**过程错误（我的责任，两条）**：
1. "链接期 VA 语义"是两个当时都自洽的理论之一（另一解释：RELA 运行时
   副本 + 渲染器读自己的副本），我在未裁决冲突的情况下部署了行 11；
2. 单次冷启动打包了两个未验证变量（钩子链首次运行 + 行 11 数据），
   违反单变量隔离。**正确流程：结构类改动先过 QEMU（a9m3-qemu 已有同
   规格菜单实现），真机只做已隔离的单变量验证。**

**修正后的新增法设计约束**：
* 行指针必须在**框架启动遍历之前**就是有效运行时值——填充时点最早为
  cave A（init_array，先于一切业务初始化），不得晚于 sound-ready 钩子；
* 或走 A7M4 式链接计划新增 RELA（加载器填充，天然有时序保证）；
* 文件中的静态指针值无论写成什么，都不得假设其语义。
* **诊断线索（待用户允许后查）**：`/tmp/a9stub.dlopen` 是否存在 = 区分
  崩溃发生在 dlopen 之前还是之后。
