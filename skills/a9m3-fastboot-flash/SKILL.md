---
name: a9m3-fastboot-flash
description: Enter Sony ILCE-9M3 (A9M3) fastboot, back up or flash a nflasha partition, and verify by SHA-256 readback. Load before any A9M3 partition write, restore, or "刷机/救砖" action.
---

# A9M3 fastboot 刷写

A9M3 没有可用的官方 fastboot 入口；Fastboot 模式由 **RP2040 板**（`uart_boot`
草图 + `artifacts/fastboot_a7m4.bin` 载荷）经 UART 串口引导注入，与 A7M4
共用同一份载荷。因此设备在 `fastboot devices` 里显示为 **`ILCE7M4-fastboot`**
——这是正常的，不代表接错了机器。

一次完整写入只允许是这四步，顺序不可调换：

```
enter  →  flash  →  readback SHA-256 比对  →  reboot
```

任何一步失败就停下，**不要**为了"再看一眼"而重启相机。

## 前置条件

| 项 | 要求 |
|---|---|
| RP2040 板 | 已烧 `a9m3-unbrick/uart_boot_*/uart_boot_*.ino.uf2`，插在相机 UART 排线位 |
| USB | 数据线直连电脑；`a9m3-unbrick/tools/platform-tools/fastboot.exe` 可用 |
| 电源 | 电池电量 ≥ 50%，或全程使用假电池供电；**刷写期间不得断电** |
| Python | `a9m3-looks-port\.venv\Scripts\python.exe`（带 pyserial / tqdm） |
| 环境变量 | `$env:PYTHONIOENCODING = "utf-8"` |

脚本一律用 `text=False` 读取子进程输出：Windows 下 `fastboot.exe` 的输出
含非 UTF-8 字节，`text=True` 会抛 `UnicodeDecodeError: 'gbk' codec`。

## 脚本

`skills/a9m3-fastboot-flash/scripts/a9m3_fastboot.py`，自带仓库根定位，
可在任意工作目录调用。

```powershell
$py = "a9m3-looks-port\.venv\Scripts\python.exe"
$s  = "a9m3-custom-firmware\skills\a9m3-fastboot-flash\scripts\a9m3_fastboot.py"

& $py $s status                              # 只读：设备是否在 fastboot
& $py $s enter                               # 推载荷并确认进入 fastboot
& $py $s backup nflasha15                    # 出厂备份 -> output/live-backup/
& $py $s flash nflasha15 --image <img.bin> --reboot
& $py $s verify nflasha15 --image <img.bin>  # 只做读回比对，不写入
& $py $s reboot                              # 校验通过后才退出 fastboot
```

`flash` 默认**强制**读回校验（`--no-verify` 仅用于调试）；校验通过才
`--reboot`。`--keep-readback` 保留读回镜像便于事后取证。

## 分区表（4.00，eMMC 1,864 MiB）

| 分区 | 大小 | 挂载 / 内容 | 自定义固件约束 |
|---|---|---|---|
| `nflasha2` | 20,971,520 | `/setting` vfat rw（`Backup.bin`、`csnd_*`） | 可写 |
| `nflasha5` | 314,572,800 | `WBI2` 热启动快照集 | **必须 `WBI3`** |
| `nflasha7` | 16,777,216 | `/` ext2 ro（真根，SSH 钩子所在） | 可写 |
| `nflasha8` | 67,108,864 | `/cp` vfat rw（`cpapp-b.bin` = CP 应用） | **保持原厂** |
| `nflasha15` | 847,249,408 | `/usr` ext2 ro（`appFw.so` + 68 个 `.uxc`） | 可写 |

脚本会校验镜像大小必须等于分区大小；`nflasha5` 的 `WBI2` 头会被直接拒绝
（`--allow-wbi2` 强制放行，仅在恢复原厂时使用）。

## 两条硬规则

1. **`nflasha5` 必须是 `WBI3`。**
   出厂镜像头 4 字节是 `WBI2`，含义是"RAM 里已有一份原厂 `appFw.so` 快照"。
   只要 `nflasha15` 里的 `appFw.so` 被改过，头就必须改成 `WBI3`（只改前 4
   字节，其余结构原样保留）让内核走完整冷启动，否则相机恢复旧快照、补丁
   永远不生效。代价只有冷启动慢几秒。
2. **`nflasha8` 保持原厂。**
   `cpapp-b.bin` 是 CP（Cetus）侧应用。快门音在 AP 侧注册 `KindID` 即可生效，
   不需要改 CP；改 CP 只会让 CP 失步、产线校核失败。恢复目标即
   `output/live-backup/nflasha8_live.bin`。

## 读回校验机制

Sony 的 fastboot 没有 `fastboot fetch`。读回是两段：

```
fastboot oem partition dump <part>     # 把分区暂存到设备的 download buffer
fastboot get_staged <out.bin>          # 把暂存内容取回主机
```

`get_staged` 耗时与分区大小成正比（`nflasha15` ≈ 65 s，`nflasha5` ≈ 25 s），
`flash` 同样（`nflasha15` ≈ 70 s）。两个超时都按 3600 s 设置。

## 常见故障

| 现象 | 处理 |
|---|---|
| `fastboot devices` 空 | 重插 RP2040；换 `uart_boot_*` 波特率版本；`enter` 重试 |
| 刷写后设备消失 | 正常（大分区会掉线）；`enter` 重新进入后再读回 |
| `get_staged` 报错 | 先确认 `oem partition dump` 输出含 `hint`，否则分区名拼错 |
| 读回 SHA-256 不匹配 | **不要重启**；重新 `flash` 一次，仍不符则用 `live-backup` 还原 |
| `UnicodeDecodeError: 'gbk'` | 子进程必须 `text=False`，见上文 |

## 恢复原厂

所有分区出厂镜像都在 `a9m3-custom-firmware/output/live-backup/`：

```powershell
& $py $s flash nflasha15 --image a9m3-custom-firmware\output\live-backup\nflasha15_live.bin --reboot
& $py $s flash nflasha8  --image a9m3-custom-firmware\output\live-backup\nflasha8_live.bin
& $py $s flash nflasha7  --image a9m3-custom-firmware\output\live-backup\nflasha7_live.bin
```

`nflasha5` 恢复原厂时用 `--allow-wbi2` 并刷回原厂 `nflasha5_live.bin`。

## 生成待刷镜像

`nflasha15` 镜像不是直接改文件，而是把产物写进 ext2 再刷：

```powershell
# 1) 构建 appFw.so + 68 个 .uxc -> output/a9m3-custom-sounds/
& $py a9m3-custom-firmware\build_a9m3_custom_sounds.py
# 2) 在 WSL 里 copy 出厂镜像并用 debugfs 覆盖文件（保留 inode/权限）
#    产物 -> output/fastboot-flash/nflasha15_custom_sounds.bin
# 3) 再按上文 flash + readback
```

`debugfs` 写完必须 `e2fsck -fn` 通过、并与构建产物 `cmp` 逐字节一致，才允许
进入 fastboot。