# appFw 新增 PT_LOAD 代码段（boot-time hook）

## 产物

- `build/newseg/appFw.newseg.so`
  - SHA-256 `5337c63865a60d3b232229edbd163fc828530ed4261fd592a7a3dfc944b347dc`
  - 大小 97,259,520 B
- `build/newseg/nflasha15.newseg.img`
  - 已把上述 appFw 写入官方 nflasha15 镜像
  - 大小 847,249,408 B

## ELF 修改

1. 复用第 5 个 program header（原 `GNU_STACK`，索引 4，文件偏移 `0x40+4*56`）：
   - `p_type=PT_LOAD(1)`
   - `p_flags=RWX(7)`
   - `p_offset=0x5CC0000`
   - `p_vaddr=0x9600000`
   - `p_filesz=0x1000`
   - `p_memsz=0x1000`
   - `p_align=0x1000`
2. 文件尾部追加 `0x1000`，代码在 `0x9600000`。
3. 入口 `0x1930A98` 写 `b 0x9600000`。
4. 新段末尾 log buffer 在 `0x9600800`，记录 x0–x4。

这个新段不覆盖任何现有函数，解决了 `0x17BE728` 被切档路径使用的问题。

## 安装

只能 **离线刷 nflasha15**，不能运行中 `cp`（appFw 97MB，运行中替换会 reset）：

```sh
fastboot flash nflasha15 build/newseg/nflasha15.newseg.img
fastboot reboot
```

需要相机 **关机、装电池**，RP2040 接主机；`push_payload_win.py` 成功后
`[mira] fastboot ready` 才可刷。

## 回滚

```sh
fastboot flash nflasha15 a9m3-unbrick/backups/nflasha15_postfix_20261025.bin
fastboot reboot
```

## 风险

- 新 PT_LOAD 使用 RWX；若 kernel/loader 拒绝，im.elf 可能不启动；
- 入口 B 到 `0x9600000` 的位移在 ±128MB 内（0x7CCF568）；
- 首次启动只记录 loader 调用，不改菜单数据。

## 首次真机启动成功（2026-11-01）

- `nflasha15.newseg.img` 已刷入并开机；
- `/proc/<pid>/maps` 出现新段：

```text
7f7c831000-7f7c832000 rwxp 05cc0000 /usr/lib/appFw.so
```

对应 VA `0x9600000`；
- `im.elf` 正常启动，UI 可用；
- 入口 `0x1930A98` 的 hook 已生效，`0x9600800` 日志可读。

首轮记录到的 loader 调用：

```text
kind 0x330  count 0
kind 0x2BB  count 0x2E (46)
kind 0x2BC  count 0x2C (44)
kind 0x2BB  count 0x2E
kind 0x32D  count 0
```

仍然没有 count=10，说明 Shutter/Silent 仍属于某个 46/44 元素 screen 的嵌套结构。

下一步：在新段 hook 中记录每个元素的 type/key，定位 46/44 元素里 Shutter 的 10 行区段。
