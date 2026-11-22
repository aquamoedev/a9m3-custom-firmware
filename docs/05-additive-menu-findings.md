# 真正新增菜单：RAM 实验结果（2026-10-31）

## 结论

**只改屏幕记录 count + 追加行不可行。** 即使第 11 行完全复制现有第 6 行的
key/descriptor，按 MENU 仍立即卡死/重启。说明渲染器不是简单按
`page_record+8` 的 count 遍历；它还有一张**固定 10 行的本地/全局行表**，
或对 count 做了固定上界检查。

## 已做实验

| 实验 | 改动 | 结果 |
|---|---|---|
| 12 行加法 | count 10→12，追加 donor 5 选项/2 选项两行 | 打开菜单立即卡死重启 |
| 11 行复制 | count 10→11，第 10 行复制现有第 6 行 `{key=0x136,desc=0x5303D80}` | 按 MENU 立即崩溃 |

两次都只改运行中 im.elf 的 appFw `r--p` 页，未改盘；重启即恢复。

## 为什么不是“没渲染”

- 12 行版本不是静默忽略，而是崩溃；
- 11 行复制版本没有新 key/描述符，仍然崩溃；
- 因此问题在 **count 扩容本身**，不是 donor 或新 key 的可见性。

## 下一步（代码层，不再盲写数据）

1. 在 appFw 中定位读取 `0x49B31F8` 屏幕记录的渲染函数：
   - 静态 xref 为 0；UI 可能通过文件/偏移表访问；
   - 用 SSH + ptrace 在 `0x7f605de1f8` 设**硬件读 watchpoint**，按 MENU 捕获 PC；
   - 或对 im.elf 做全内存扫描，找 10 行数组的运行时副本。
2. 找到固定行表后，优先**扩大该表/上界**，而不是改 page count；
3. 若固定表不可扩，改用**新 screen record + 新页表项**，而不是在现有页追加；
4. 所有改动先 RAM 验证，SSH 可重连，不刷盘。

## SSH 现状

- WBI3 首次新加载 + nflasha7 `setup_console` 钩子时，2222 自动起，已验证。
- 后续重启 2222 消失；怀疑 WBI 快照/marker 在关机时被重写，rootfs 钩子不再执行。
  需要把启动钩子放进**每次启动都会执行的路径**（或改 WBI 快照），不能只靠
  一次性 WBI3。
- 当前相机网络不可达时，先断电重开/唤醒；USB jiritsu 可重新起 2222。

## 2026-10-31 深夜补充：盘上加法也 bootloop

为了排除“运行时改 count 没重新分配”的假设，把 12 行加法 appFw **写入盘上**
（`/usr/lib/appFw.so` 哈希 `3958b0c9…`，重启后读回一致），并安装对应 UXC。
结果：**开机进入 appFw 即崩溃/循环重启**，不是“只显示 10 行”。

这把结论钉死：

- 不是“运行时表只有 10 项、盘上会按 12 分配”；
- 渲染器对“快门/静音”页有**编译期固定行数/固定行表**，数据里 count=12 会越界；
- 只改 screen record 的任何方案（RAM 或盘上）都不可行。

恢复：fastboot 重刷 stock `nflasha15` + stock `nflasha7`，相机已恢复启动
（appFw 官方、rootfs 官方；SSH 钩子已移除）。

## 2026-11-01 关键修正：行表上限是 23，不是 10

在 appFw 里定位到菜单组表 view 类（`view_list_menu_group_table` 相关）的构造函数：

- 文件偏移 `0x1955ce0` 的循环把 **23 个 0x990 字节的 row 对象**逐个初始化；
- `0x1955d14: mov w25, #0x17`（23）；
- 每个对象写入 `-1` 哨兵、默认值，然后 `cmp x19, x23` 循环；
- 说明渲染器的 row 表容量是 **23**，与 page record 的 23 行槽位一致。

因此：

- 12 行 **不越界**；
- 之前 12 行 donor 补丁的 bootloop **不是行数上限导致**，而是 donor 描述符
  （`0x5396A48` / `0x53A3640`，表 A 的 extern key 0xFB1/0xEA8）在菜单上下文非法；
- 11 行 RAM 复制崩溃也很可能是 ptrace 写 r--p 后进程状态/COW 问题，不能作为行数结论。

## 下一步：用“有效描述符”做 12 行验证

1. 盘上只改：
   - count 10→12；
   - 第 10 行 = 复制现有第 6 行 `{0x136, 0x5303D80}`；
   - 第 11 行 = 复制现有第 7 行 `{0x137, 0x5303CC0}`；
   - 不改 donor、不改 UXC。
2. 预期：能启动，菜单出现 12 行（第 10/11 行是重复项）。
3. 若成功，再做**新描述符**：
   - 把 row 6/7 的 descriptor + option records 复制到 appFw 空闲数据区；
   - 只改副本的文本 ID/选项文本指针；
   - 新行指向副本，不碰原行、不碰 donor。
4. 所有指针仍用 link-VA（UI 按文件/链接地址读取），不需要扩 `.rela.dyn`。

## 2026-11-01 再修正：count 本身不是安全的加法杠杆

- 23 行 row 对象容量已确认（`0x1955ce0` 循环 23 次），所以不是“最多 10 行”。
- 但 RAM 里把 page record count 10→12 即使用：
  - 唯一 key `0x59E/0x59F`；
  - 有效描述符（复制 row 6/7）；
  - 不改 UXC、不改 donor；
  仍然崩溃。
- 说明 **page record +8 的 count 与另一处固定页面布局/拷贝计数绑定**；单独改它会造成不一致，而不是扩容。
- 下一步必须找“第二处 count/布局表”，或新增独立 screen record，而不是继续改这个 count。

## 下一步：watchpoint 找“第二处布局”

已排除：
- 23 行容量不足；
- donor 非法；
- 重复 key。

仍崩说明 page record count 与另一处布局/拷贝计数绑定。下一步不再改数据，改为：

1. 用 ptrace 在运行中 `page_record+8`（count 字段）设 **硬件读 watchpoint**；
2. 打开“拍摄→快门/静音”，捕获第一个读 count 的 PC；
3. 反汇编该函数，找它把 count 写到哪个屏幕对象/布局表；
4. 若目标是一个 23 项 row 表 + 一个可见/布局计数，先同步扩布局计数，再改 page count；
5. 仍只写 `/proc/<pid>/mem`，不写盘。

这才有可能真正新增，而不是继续猜 count。

## 2026-11-01 最终判定：page record 不能原地扩行

又做了更严格的两组单行 RAM 实验：

| 第 11 行内容 | count | 结果 |
|---|---|---|
| key 0x543（表 A 有效）+ 现有 row6 描述符 | 11 | 崩 |
| key 0x9 + **它自己的**表 A 描述符 0x540DD50（完整一致、未显示） | 11 | 崩 |
| key 0x543 + 现有 row6 描述符，**count 仍 10**（只写 slot10） | 10 | 崩 |

结论：

1. **page record +8 不是可自由修改的“行数”**；它更像 screen/layout id 或与固定布局绑定。改成 11 会选到不存在的布局，立即崩。
2. **slot 10 之后的 0x238 空间也不是空闲行槽**；即使 count 不变，写入 slot10 也会破坏该记录后面的数据，立即崩。
3. 之前看到的 23 行循环是**通用 row 控件容量**，不代表每个 page record 都能原地扩到 23 行。

因此：**“在现有 screen record 上追加行”在数据层不可行**，无论 RAM 还是盘上。真正新增必须：

- 新增一个独立 screen record（12 行）并注册到页面表；或
- 用代码 hook 在现有页面上叠加自定义列表（不改原 10 行）。

下一步优先找 62 个 screen record 的**注册/查找方式**（按 screen id/索引），为“新 record + 注册”做准备；不再改现有 record 的 count/slot。

## 2026-11-01 结构定论：page record 是固定布局，不是可扩数组

- `0x49B2270 + 7*0x238 = 0x49B31F8`，确认“快门/静音”是第 7 个 screen record；
- 但 record 并不都是 0x238：`0x49BAC40` 处还有 `flags=0x24, title=0x0200607F, count=7`
  的另一种 record，说明数组是**混合布局/变长记录**；
- 当前 record 的 10 行后面不是空闲 13 行，而是紧接其他数据/记录；
- 因此写 slot10 会破坏后续结构，改 count 会选错布局。

**结论：数据层无法“新增行”。** 要实现真正新增，只剩：

1. 代码 hook：在 `view_list_menu_group_table` 构造/绘制路径上追加两行
   （23 行容量已证实足够）；
2. 或新增独立 screen record + 注册/入口（需要改页面表/代码）。

下一步优先做 1：定位 `view_list_menu_group_table` 的构造参数（行数组/count），
用 native hook 把 count 从 10 改成 12，并追加两行有效 key/descriptor；
仍先 RAM 验证，不写盘。

## 2026-11-01 代码层：菜单页对象的分配与构造

用 appFw 的 **400KB 代码切片**（0x1900000-0x1964000，raw base 0x1900000）载入
Ghidra，成功反编译（完整 97MB 导入会超时）。

- `FUN_0192f654`：通用 screen 对象工厂
  - 每个对象大小 **0x21AC70**；
  - 调用构造函数 `FUN_01955dfc`；
  - 之后调用 vtable+0x140 的初始化。
- `FUN_01955dfc`：`view_list_menu_group_table` 构造
  - 从 param 读：
    - `[param+0x00]` -> this+0x1B8
    - `[param+0x08]` -> this+0x1C0
    - `[param+0x10]` -> this+0x1C8
    - `[param+0x20]` -> this+0x1D0  ← 行数/布局计数候选
    - `[param+0x28]` -> this+0x1D4
    - `[param+0x24]` -> this+0x21A0C68
  - 基类 `FUN_01955ce0` 初始化 **23 个 0x990 字节 row 对象**，每个 +0x918 写 0x17。
- 因此真正要改的是 **param 的来源/字段**，而不是 page record 的 +8。

下一步：找 `FUN_0192f654` 的调用者/param 构造处，确认 `param+0x20` 是否就是
页面的行数；若是，在 RAM 中只改 param 副本 + 追加行，再验证。

## 2026-11-01 定性：page record +8 是 screen type，不是行数

在 appFw 代码 `0x1930d34` 找到页面工厂分派：

```asm
1930d34: adrp x0, 0x4989000
1930d38: add  x0, x0, #0xc00      // 工厂表基址 0x4989C00
1930d3c: ldr  x8, [x0, x1, lsl #3] // x1 = [screen_record+8]
1930d48: blr  x8
```

- 工厂表 `0x4989C00` 是函数指针数组；
- 索引就是 screen record 的 `+8`；
- “快门/静音”记录 `+8 = 0x0A`，所以使用 **工厂 #10 = `0x1922E38`**；
- 把它改成 11/12 会调用**别的 screen 类型的工厂**，对象大小/布局不同，立即崩。

因此：

> `page_record+8` 是 **screen type ID**，不是行数。  
> 之前的“count”命名是错的。

工厂 #10 只分配 **0x590** 字节并调用 `0x198BE84` 构造一个 screen 描述对象；
23 行 `view_list_menu_group_table` 是后续根据 param 创建的。真正行数在
**param（6 个 qword）** 里，下一步跟 `0x198BE84` / param 布局。

真正新增需要：
1. 新 screen type + 工厂表项（12 行布局）；或
2. 改工厂 #10/其 param，让后续 table 创建 12 行。

## 2026-11-01 找到真正的元素加载器 `FUN_01930A98`

反编译 `0x1930A98`（screen 元素加载器）：

```c
void FUN_01930a98(long self, uint screen_kind, long *elem_array,
                  ulong elem_count, uint flags)
{
  ...
  *(self+0x5DD0) = elem_count;
  if (999 < elem_count) assert(...);
  for (uVar16 = 0; uVar16 != elem_count; uVar16++) {
      desc = elem_array + uVar16*0x48;   // 9 qwords / 元素
      type = *(int *)(*desc + 8);        // 元素类型
      factory = fp_table_0x4989C00[type]; // screen 工厂
      ...
  }
}
```

- `elem_count`（x3）就是**元素/行数**；
- `elem_array`（x2）是 **0x48 字节/元素** 的数组；
- 每个元素 descriptor 的 `[0]` 指向 `{..., +8=type}` 的结构，type 选工厂；
- 当前 10 行就是 `elem_count=10`，数组 10 个元素。

**真正加行的正确位置**：在 `FUN_01930A98` 入口把
`param_3/param_4` 换成 12 元素数组（复制原 10 + 追加 2），而不是改
screen record 的 type/+8。

下一步：
1. 在运行态 hook `FUN_01930A98` 入口（短跳板到自定义代码）；
2. malloc `12*0x48`，复制原 10 元素，追加 2 个有效 descriptor；
3. 用新数组/12 调用原函数；
4. 先复制现有两行验证能显示 12 行，再换成自定义描述符。

## 2026-11-01 Frida 尝试与 loader hook 位置

- frida-server 17.25.0 arm64 可上传并在相机运行（端口 27042）；
- `frida -H ... -n im.elf` attach 时 agent sync 超时，im.elf 被停在 `tracing stop`；
- 杀掉 tracer 后进程仍 `T`，只能 kill im.elf 让其重启恢复；
- 因此 **attach 模式不可用**，后续要么 Frida `spawn`（启动时注入），要么原生 trampoline。

已确认正确的 hook 点：

- `FUN_01930A98` 是元素加载器；
- `x2 = elem_array`，`x3 = elem_count`；
- 当前 Shutter/Silent 是 `count=10`、每元素 `0x48`；
- 在入口把数组扩成 12、count=12，即可在不改 screen record 的情况下加两行。

下一步不再 attach 运行中的 im.elf；改用：

1. 原生 trampoline patch `FUN_01930A98` 入口（写入 appFw text 的 code cave）；
2. 或 Frida `spawn` im.elf（启动时注入，避免 attach sync 超时）。

## 2026-11-01 下轮实现：loader 入口 16 字节绝对跳板

- `FUN_01930A98` 入口在 appFw text；libObj 的 code cave 距离 appFw 约 850MB，超出 B 的 ±128MB；
- 因此入口 patch 用 **16 字节绝对跳板**：

```asm
ldr x16, #8
br  x16
.quad CAVE_ADDR
```

- CAVE 放在 libObj 的零填充区（文件 `0x244123`，0x89D 字节，且 `.text` 可执行）；
- CAVE 先保存 x0-x4/x29/x30，若 `x3==10`：
  - `malloc(12*0x48)`；
  - 复制原 10 元素；
  - 追加原元素 0/1 两份；
  - `x2=new, x3=12`；
- 然后执行原入口前 4 条指令，跳到 `entry+16`。
- 全部用 ptrace 写运行内存，重启即恢复；先做“12 行复制”验证，再替换自定义 descriptor。

## 2026-11-01 loader 跳板首次实测：重启，未进菜单

- 只写 `/proc/522/mem`，未写盘；
- CAVE 176B 写入 libObj 零区，入口 16B 绝对跳板写入 appFw loader；
- 用户尚未按 MENU，相机就重启：说明 loader 在**后台/启动路径**也会以 count=10 调用，
  hook 在这些上下文执行 `malloc`/改参数导致崩溃。
- 重启后 trampoline 自动消失，appFw 仍官方。

教训：不能对所有 count=10 的 loader 调用无条件扩数组。必须先只读记录
`screen_kind` 或元素 type，确认 Shutter/Silent 的唯一标识，再只对那一个调用生效。

## 2026-11-01 passthrough 跳板验证成功，logging 语义待 IDA 确认

- 透明 passthrough（只执行原入口前 4 条指令再跳回）实测按键/菜单正常；
- 说明 16B 绝对跳板 + libObj CAVE 的 plumbing 安全；
- 加只读日志后，记录到的 x1/x3 并不是预期的 kind/count（x1 像指针，
  x3 高32=0x64、低32 变化），与 Ghidra 推断的 ABI 不一致；
- 已把 loader 入口恢复原 16 字节，运行态回到原厂行为。

下一步：用 IDA 对 `0x1930A98` 做精确 ABI/参数识别（用户已确认 IDA 可用），
再按真实寄存器条件只对 Shutter/Silent 生效，避免再次无条件 hook。

## 2026-11-01 IDA RPC 确认 loader 签名

IDA 9.3 GUI + mcp-plugin 在 13337 起来后，直接 RPC 反编译 `0x1930A98`：

```c
unsigned __int64 __fastcall sub_1930A98(
    __int64 a1, int a2, __int64 **a3, unsigned __int64 a4, int a5)
```

- `a1` = screen 对象；
- `a2` = screen kind；
- `a3` = 元素数组（每个元素 9 qwords / 0x48）；
- **`a4` = 元素数量**；
- `a5` = flags。

即之前 `x2=array, x3=count` 是对的。

但只读日志中 `x3==10` 从未出现，说明 **loader 在菜单打开前就已执行完**
（页面在启动/首次构建时创建，菜单只是显示已建对象）。

因此：RAM 在 boot 后装 hook 已经太晚，必须在 **im.elf 启动/appFw 映射前**
注入，或对 appFw 文件做 code-only 的 boot hook。

## 2026-11-01 boot-time text-cave logger 成功（不挂）

- 用 IDA RPC 找到 appFw `.text` 中无调用者函数 `0x17BE728`（0x268 B）作为 CAVE；
- 入口 4B `b 0x17BE728`；
- CAVE 把 x0–x4 写到 appFw **data** 区 `0x577857C`（RW，不能写 text）；
- 再跳回 `0x1930A9C`；
- 只改代码/日志，不改菜单数据。

实测：
- im.elf 正常启动，UI 可用；
- boot 期间记录到 4 次 loader 调用；
- a4（elem_count）分别为 `0x1C`、`0x1C`、`0`、`0`，**没有 10**；
- 说明 Shutter/Silent 不是单独 count=10 的 loader；整页元素数可能是 28/46/44 等。

这修正了“a4=10”的假设：Shutter 页面可能只是某个更大 screen 元素集合的一部分。

下一步：在 boot logger 中同时记录每个元素的 type/首 descriptor，找出 Shutter 页对应的 a2/a4 和元素范围。

## 2026-11-01 boot 期 28 元素 screen 的 type 序列

修正日志地址后，28 元素 screen 前 5 个元素 type：

```text
kind=0x2F9 count=0x1C: 0x64,0x61,0x63,0x60,...
kind=0x331 count=0x1C: 0x64,0x61,0x63,0x60,...
kind=0x32D count=0
kind=0x203 count=0x40: 0x01,0x40,0x6B,0x3A,0x3D,...
```

打开 Shutter/Silent 不新增 loader 调用，说明它属于 boot 期已构建的 28/64 元素 screen。
这些 screen 更像整页/整组菜单，而不是单独 10 行页；下一步需要解析元素 descriptor/key，
把 Shutter 的 10 行区段从 28 个元素中定位出来，再做局部插入。

## 2026-11-01 重试 + 切档（纯 RAM）

- 重试 12 行 RAM：第 10/11 行用有效、唯一的表 A key/描述符（0x9/0x540DD50、0x5/0x5339E98）；
- 用户切视频档再切回照片档后打开 Shutter/Silent：**仍崩溃重启**；
- 另一组：RAM 装 loader 入口跳板 + 日志到 appFw data，切档再开 MENU：**也崩溃重启**。

结论：
- 切档不能绕过 page record 固定布局；
- 代码 cave 0x17BE728 虽然 IDA 无直接 caller，但切档路径会用到它，覆盖它会导致崩溃；
- 后续若再 hook，必须用真正未使用的 cave（libObj 零区）或新增段，不能用该函数。
