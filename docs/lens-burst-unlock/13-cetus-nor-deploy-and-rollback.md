# 13 · Cetus OSPI-NOR 部署、验收和回滚清单

适用 ILCE-9M3 4.00 与本仓库 [加固后的刷写器](<../../tools/flash_cetus_nor.py>)。本轮仅做主机模拟、离线计划和回归，`camera_writes=0`，没有连接设备、启动 fastboot、推送 payload、执行 SSH 或重启。**第 1 节可以离线执行。第 2 节及以后仅供后续实机操作，逐段选择，不要整页连续执行。**

## 1. 主机离线准备

从仓库根目录打开 PowerShell 7，使用已验证的本地 Python。所有 `--custom` 和 `--previous` 均传逻辑 CP 文件，工具内部交换 16 位字节序。传入已交换的 OSPI 载荷会造成重复交换。本轮输出的混合参考文件仅作比较，禁止用作部署目标。

```powershell
$Py = (Resolve-Path '..\a9m3-looks-port\.venv\Scripts\python.exe').Path
$Nor = 'tools/flash_cetus_nor.py'
$Probe = 'tools/probe_cetus_nor_cpapp.py'
$Pilot = 'output/research/photo-look-components/90632c7/cp/cpapp-b.bin'
$TierD = 'output/lens-burst-test-packages/tier-d-custom-lut-afc120-c932-c583/cpapp-b.bin'
$R2 = 'output/lens-afc-route2/90632c7/cpapp-b.bin'
$Mix = 'build/nor-guard-20261219/expected-mix-readonly.bin'
$BackupRoot = 'output/cetus-nor-backups'
function Assert-CPImage([string]$Path, [string]$Expected) {
    if ((Get-Item -LiteralPath $Path -ErrorAction Stop).Length -ne 20872312 -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Expected) {
        throw "镜像长度或摘要错误 $Path"
    }
}
Assert-CPImage $Pilot 'f4951fcbbf16e179d5a8f1b5ba1865ef9ea42c597b468593adc4c8cbb045dff7'
Assert-CPImage $TierD '03a5638321437c060281fbb3802c6c4c372deeb8c2d04500fdb42ca0157ff6a8'
Assert-CPImage $R2 '8c9c0de7783ccbcfe8abd483cb88542f20dbf1667178b9d62a1dae3b7ea13d8c'
Assert-CPImage $Mix '787cc3eae86c1b578edcddce72d273e0763225628e00ba9bdee4dfdd610cd258'
```

[混合参考文件](<../../build/nor-guard-20261219/expected-mix-readonly.bin>) 是在旧 Tier D 上只替换 `stock↔90632c7` 的 20 区得到的主机模型，保留 `00211000、00B86000、00B9C000、00C27000` 四区。它不是设备完整读回。若在新工作区缺失，可用这段纯离线命令在第 1 节最后一条断言之前重建。

```powershell
& $Py -B -c 'from pathlib import Path; import sys; sys.path.insert(0,"tools"); import flash_cetus_nor as n; a,b,out=map(Path,sys.argv[1:]); x=a.read_bytes(); y=b.read_bytes(); s=n.STOCK_CPAPP.read_bytes(); assert n.sha256_bytes(s)==n.STOCK_SHA256; z=b"".join((y if s[i:i+4096]==x[i:i+4096] else x)[i:i+4096] for i in range(0,len(s),4096)); assert n.sha256_bytes(z)=="787cc3eae86c1b578edcddce72d273e0763225628e00ba9bdee4dfdd610cd258"; out.parent.mkdir(parents=True,exist_ok=True); out.open("xb").write(z)' $Pilot $TierD $Mix
if ($LASTEXITCODE) { throw '模型重建失败，已有文件不会覆盖' }
```

以下五组 `plan` 均已在本机运行。第一条仅产生探针所需的候选并集，不读取硬件。保留默认账本即可；`--no-ledger` 同时关闭历史读取和写前登记，后续实机不建议使用。

```powershell
& $Py -B $Nor plan --custom $Mix --previous $TierD --previous $Pilot --previous $R2 --json
& $Py -B $Nor plan --custom $R2 --previous $Mix --previous $TierD --previous $Pilot --json
& $Py -B $Nor plan --custom $Pilot --previous $R2 --previous $TierD --reverse-trampoline --json
& $Py -B $Nor plan --restore-stock --custom $R2 --previous $TierD --previous $Pilot --json
& $Py -B $Nor plan --custom $Pilot --previous $Mix --previous $TierD --reverse-trampoline --json
```

| 场景 | 并集扇区 | 模型下预计实际写入 | 不同字节 | 计划 |
|---|---:|---:|---:|---|
| 当前混合假设与三个候选比对 | 25 | 0，探测用途 | — | [01-probe.json](<../../build/nor-guard-20261219/01-probe.json>) |
| 混合假设 → 路线 2 | 25 | 5 | 981 | [02-route2.json](<../../build/nor-guard-20261219/02-route2.json>) |
| 路线 2 → 干净 90632c7 | 25 | 5 | 892 | [03-clean-pilot.json](<../../build/nor-guard-20261219/03-clean-pilot.json>) |
| 路线 2 → 原厂 CP | 25 | 25 | 26449 | [04-stock.json](<../../build/nor-guard-20261219/04-stock.json>) |
| 混合假设 → 干净 90632c7 | 24 | 4 | 294 | [05-clean-mix.json](<../../build/nor-guard-20261219/05-clean-mix.json>) |

这些数字以本轮无既有账本为前提。`plan` 中每行 `previous_diff_bytes` 按 `--previous` 输入顺序排列。`--restore-stock` 时 `custom_diff_bytes` 表示从传入的现有镜像还原至原厂的差异。实际写入以逐区现场比对为准。并集不是全片扫描，无法覆盖未提供、未登记的未知改动。若历史上还用过其他版本，增加对应 `--previous`，或指定 `--extra-sector 0x...` 绝对偏移，再重新计划。不同机身请使用独立的 `--ledger-path`，并在所有命令中保持一致。

## 2. 后续实机前态确认，仅作命令清单

核实设备、备份、供电以及已知可恢复的维护通道。请勿在相机正常运行的 SSH 会话中把这些命令当成普通 RAM 测试。`probe` 和 `verify` 均调用既有 `enter_nor_fastboot`，可能通过 RP2040 载入维护 payload。旧能力检测会发送受保护的 `norerase:0`，依赖预期 payload 拒绝该地址。`probe` 不运行写擦自测，结束时留在维护态。**`dry-run` 是实际写入并擦除 `0x03FF0000` 的测试，绝非离线预览。**

```powershell
& $Py -B $Probe --no-defaults --candidate "pilot=$Pilot" --candidate "tierD=$TierD" --candidate "route2=$R2" --candidate "mixed=$Mix"
if ($LASTEXITCODE) { throw '探测异常，停止' }
```

预期混合模型命中 `mixed 25/25`、`pilot 21/25`、`tierD 11/25`、`route2 20/25`、`stock 1/25`。探针打印候选命中数，即使没有候选完全命中也可能返回 0。务必检查摘要表、每区命中和下列独立比较。出现未知内容或预期不符时停止，重新核对当前状态。若已经是干净 Pilot，直接按干净 Pilot 做对照，不应将其误判成混合前态。

```powershell
& $Py -B $Nor verify --custom $Mix --previous $TierD --previous $Pilot --previous $R2
if ($LASTEXITCODE) { throw '现场与混合前态假设不符，停止' }
```

## 3. 部署路线 2

两种方案任选一个。**若现场确有旧 D 的跳转，建议先清理至 90632c7 并验收，再开始新会话。** 旧 D 与路线 2 共用 `0x00211000`。直接覆盖旧跳板与修改旧重定向之间若掉电，仍可能形成跨版本错误跳转。排序只能降低风险。两段部署会生成两个会话，回到最初混合态时需反向恢复两次。

### 可选第一段，先解除旧 D 并恢复 Pilot

```powershell
$CleanTag = 'clean-' + [guid]::NewGuid().ToString('N')
& $Py -B $Nor flash --custom $Pilot --previous $Mix --previous $TierD --reverse-trampoline --tag $CleanTag
if ($LASTEXITCODE) { throw '清理失败，不重启；记录终端打印的备份目录' }
$CleanSession = @(Get-ChildItem -LiteralPath $BackupRoot -Directory -Filter "*-$CleanTag-*")
if ($CleanSession.Count -ne 1) { throw '未唯一识别清理会话' }
$CleanBackup = $CleanSession[0].FullName
& $Py -B $Nor verify --custom $Pilot --previous $Mix --previous $TierD --previous $R2
if ($LASTEXITCODE) { throw 'Pilot 前态复验失败，停止' }
```

### 安装与验收

若选择直接部署，先通过第 2 节的混合模型比较。若已经清理，最近一次会话的刷前状态为干净 Pilot。两者实际目标扇区顺序相同，`00211000 → 00B1F000 → 00B86000 → 00B9C000 → 00C27000`。没有变化的扇区只备份和核验。以下 `--reboot` 在完整复核成功后才执行。需要留在维护态单独 `verify` 时去掉 `--reboot`。

```powershell
$Tag = 'r2-' + [guid]::NewGuid().ToString('N')
& $Py -B $Nor flash --custom $R2 --previous $Mix --previous $TierD --previous $Pilot --tag $Tag --reboot
$FlashResult = $LASTEXITCODE
$Sessions = @(Get-ChildItem -LiteralPath $BackupRoot -Directory -Filter "*-$Tag-*")
if ($Sessions.Count -ne 1) { throw '未唯一识别备份目录，请核对终端输出，不要猜测最近会话' }
$Backup = $Sessions[0].FullName
Write-Output $Backup
if ($FlashResult) { throw '部署或重启失败，先看 session-manifest.json，禁止盲目重复操作' }
```

验收时应看到 `Verified 25 union sectors, written=5, skipped=20`，并核对会话清单 `state=verified`、目标 SHA-256、逐区 `after_sha256` 和备份路径。若账本有额外历史，核验及跳过数相应增加。下条是可选的独立硬件复核；若已重启，将需要再次进入维护态。

```powershell
& $Py -B $Nor verify --custom $R2 --previous $Mix --previous $TierD --previous $Pilot
if ($LASTEXITCODE) { throw '路线 2 复验不一致，停止' }
```

确认维护态退出后，按 [路线 2 的实机验收节次](<12-route2-design-and-verification.md>) 复核原厂快慢镜头、协议与相机日志，再分 30、60、120 fps 观察副厂曝光和逐帧合焦。离线通过没有证明真实吞吐或合焦率。

## 4. 回滚，三种目标任选其一

### A. 恢复指定刷写会话之前的原始字节

```powershell
& $Py -B $Nor rollback --backup-dir $Backup --reboot
if ($LASTEXITCODE) { throw '回滚失败，停止并核查备份与设备' }
```

`$Backup` 为第 3 节实际输出的独立目录。重新打开终端后先运行第 1 节变量定义，再将 `$Backup` 设为该目录的准确路径。不要指向旧 `pre-clut-backup` 或镜像包内的参考扇区目录。直接部署的回滚将旧 D 残留一起恢复。两段部署若需恢复最初混合态，先回滚 `$Backup` 到 Pilot，再用同一命令将参数换成 `$CleanBackup`。如需连续恢复两次，第一步去掉 `--reboot`，核实回到 Pilot 后再执行第二步。

### B. 从路线 2 清理为纯净 90632c7

```powershell
& $Py -B $Nor flash --custom $Pilot --previous $R2 --previous $TierD --reverse-trampoline --tag clean906 --reboot
if ($LASTEXITCODE) { throw '恢复 Pilot 失败' }
```

默认账本完整时，模拟已验证单独 `flash --custom $Pilot` 也能覆盖这五区。显式带上旧镜像可防止换主机或账本缺失。高址四区先恢复，`00211000` 最后恢复。

### C. 从路线 2 恢复官方 4.00 CP

```powershell
& $Py -B $Nor flash --restore-stock --custom $R2 --previous $TierD --previous $Pilot --tag stock400 --reboot
if ($LASTEXITCODE) { throw '恢复原厂 CP 失败' }
```

该命令只处理 Cetus OSPI-NOR 的 CP 并集。它不会还原 AP、eMMC 或其他分区。需事先确认 AP / CP 配对及整机恢复方案，不能将其视为整机恢复出厂。独立复核可用 `verify --target stock --custom $R2 --previous $TierD --previous $Pilot`。

## 5. 操作边界

- 必须保存整个时间戳会话目录和 `session-manifest.json`。清单完整性校验用于检测误改或损坏，不提供数字签名。相同 JEDEC 型号并不能唯一识别机身。备份与机身应一一对应。
- 账本会在每次实际目标写入前保守登记，断电可能多登记一项。该账本不是完整备份。旧工具的独立修复模式不会自动获得新事务保护，不用于本次回退。
- 任何校验或传输异常都应停止。保存会话路径、异常位置及日志；未完成的会话也可以在完整性核查通过后作为恢复输入。若整个会话尚未发布，程序还未开始目标写入。若自测中断，先核查测试区状态，不要直接跳过自测继续刷写。
