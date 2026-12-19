# A9M3 自定义固件与工具

> **操作风险声明**
>
> 修改或写入相机固件可能导致永久变砖、设置丢失或硬件损伤。任何写入前先用
> `backup_a9m3.py` 完整备份自己的机身；固件更新必须使用索尼原厂电池；写入期间
> 保持稳定供电与连接。所有工具默认"先只读核验、再写入"，请勿跳过。

**适用机型：Sony ILCE-9M3（A9 III / A9M3），官方 4.00 固件。**
兼容性由每个文件的完整 SHA-256 与地址布局确定，其他基线必须重新核对。

本项目参照 [Erlla/sony-a7m4-custom-firmware](https://github.com/Erlla/sony-a7m4-custom-firmware)
的路线，把 A7M4 已验证的功能移植思路落到 A9M3 上。仓库整合了本工作区
（a9m3-looks-port / a9m3-sound-menu / a9m3-fw-analysis / a9m3-recovery）已达成
的成果，并补齐了原来缺失的打包/签名链与槽位/导入规范。

## 三项目标与当前状态

| 目标 | 状态 | 文档 |
|---|---|---|
| 1. 打包/签名/安装链 | ✅ 容器编解码器**全字节精确**通过原厂双向验收；**包签名层已破解**（RSA-2048/PKCS#1 v1.5/SHA-256，签名域实证 + `resign` 重签工具）；worker 安装链整合完成 | [docs/01-install-chain.md](docs/01-install-chain.md) |
| 2. 自定义菜单 | ✅ 补丁工具链完整重建（哈希与真机验证版一致）+ **接线跳板已实现**（Unicorn 11/11）；剩两个只读硬件步骤（键识别/调用点定位） | [docs/02-custom-menu.md](docs/02-custom-menu.md) |
| 3. 自定义快门声音 | ✅ 播放链真机已验证 + **选择感知钩子 v3 与接线跳板已实现**（离线 51 项验收）；QEMU M5 已实现同规格 UI；剩两个只读硬件步骤 | [docs/03-custom-shutter-sound.md](docs/03-custom-shutter-sound.md) |

"真机已验证"指此前会话在 ILCE-9M3 4.00 实机上完成并有读回证据的部分；
"离线验收"指本仓库的工具在主机上对原厂文件完成的确定性检查（含 Unicorn
模拟执行）；"硬件步骤"指文档给出精确操作流程、必须接机执行的环节。

## 目录导航

| 位置 | 内容 |
|---|---|
| `package_bodydata.py` | BODYDATA.DAT（UFU + CXD90057_k8）编解码与重打包；`verify`/`pack`/`show`/`signature`/`resign` |
| `check_updater_trust.py` | 从 initrd 解包目录复算信任根（公钥指纹 + 四库 `verifyKey`/`VerifySignature` 哈希 + 请求号站点），21 项断言 |
| `menu_rows.py` 等 5 个菜单脚本 | 自定义快门声音菜单补丁：审计/构建/安装/状态/还原 |
| `wav_import.py` | 媒体卡 `/Private/Sony/PRO/Sound` WAV 导入规则 + filter-0 转换 |
| `sound_slots.py` | 快门声音 A/B/C/D 槽位库与选择状态（`/setting/csnd/` 格式） |
| `native/csnd_wiring.c` + `build_csnd_wiring.py` | 确认/光标 .text 跳板（Unicorn 逻辑验收 11/11） |
| `read_backup_sweep.py` | 真机 (bank,key) 键识别（只读） |
| `a9m3_camera_census.py` / `backup_a9m3.py` / `read_a9m3_file.py` | 机身清点 / 全量备份 / 文件读回 |
| `run_a9m3_worker.py` / `run_a9m3_boot_file_worker.py` / `run_a9m3_inplace_file_worker.py` | root worker 执行器（mode 0/1/2） |
| `native/` | 钩子与 worker 的 C 源码 |
| `artifacts/` | 已验证的菜单补丁、语言银行、boot hook、worker、示例音源 |
| `profiles/a9m3-400-baseline.json` | 全部基线哈希、菜单结构常量、容器格式参数 |
| `profiles/a9m3-400-updater-verifykey.json` | 更新器信任根：initrd 公钥指纹、四个库的 `verifyKey`/`VerifySignature` 偏移与函数哈希 |
| `ssh-channel/` | **SSH 调试通道**：开启方法（`README.md`）+ worker 源码/构建器/驱动/载荷；`ssh_a9m3.py '命令'` 即 root shell |

## 外部依赖（工作区兄弟目录，不随仓库分发）

| 路径 | 用途 |
|---|---|
| `a7c2-fl23-research/src/fl23` | USB 传输层（worker 安装链） |
| `a7c2-v3.0.2` | fwtool 密钥库（k8 加解密）、shutter_sound 编解码器 |
| `a9m3-qemu/scripts/probe` | appFw 菜单结构解析器（menu_rows 依赖） |
| `unpacked/a9m3_fw` | 原厂 4.00 解包（唯一允许的补丁输入） |
| `a9m3-fw-analysis` | 容器/引导/根文件系统的分析文档 |
| `a9m3-looks-port/.venv` | Python 3.12 运行环境（pycryptodome、pyelftools、numpy） |

脚本按"工作区兄弟目录"约定解析路径；把本仓库放在 `SONY_Camera_RE/` 下即可
直接运行。Python 解释器可用环境变量 `A9M3FW_PYTHON` 覆盖。

## 快速开始（只读操作）

```powershell
# 1. 机身状态清点（只读）：哪些文件与原厂不一致
..\.venv\Scripts\python.exe a9m3_camera_census.py --out census-run-01

# 2. 容器验收（离线）：解密原厂 BODYDATA.DAT 并与解包 fdat 逐字节比对
..\.venv\Scripts\python.exe package_bodydata.py verify --bodydata ..\firemware\a9m3\BODYDATA.DAT --fdat ..\unpacked\a9m3_fw\firmware.fdat

# 3. 菜单结构断言（离线，41 条）
..\.venv\Scripts\python.exe menu_rows.py audit

# 4. 包签名核验（离线，需要机内 initrd 的 /etc/VerificationKey.pem）
..\.venv\Scripts\python.exe package_bodydata.py signature --bodydata ..\firemware\a9m3\BODYDATA.DAT --public-key local\initrd\VerificationKey.pem --expect-key-sha256 be79b3323d7d92dff52175fc6d12825d73cfc68c32e4fcbca5c7d36fc04bdf10

# 5. 信任根复算（离线，21 项断言；initrd 解包目录里需有 etc/ 与 usr/lib/）
..\.venv\Scripts\python.exe check_updater_trust.py --initrd-root local\initrd
```

已完成的离线验收基线：

| 验收 | 结果 |
|---|---|
| `package_bodydata.py verify`（1,111,991,296 B 全量解密比对） | PASS（字节精确） |
| `package_bodydata.py pack` + 重解密回读 | PASS |
| `pack` 输出 vs 原厂 BODYDATA.DAT | **SHA-256 一致**（`657f501c…`，全字节重建） |
| `package_bodydata.py signature`（原厂包 vs initrd 公钥） | **VALID**；签名域边界四种偏移错误全部 INVALID |
| `package_bodydata.py resign`（测试密钥重签）+ 双钥核验 | PASS（自备公钥 VALID / 厂商公钥 INVALID；仅 256 B 签名 + 4 B DEND crc 变化） |
| `menu_rows.py audit` | 41/41 PASS |
| `menu_rows.py build` 重建 appFw | `92ec4b6f…` == 真机验证版菜单补丁 |
| `wav_import.py convert` 重编码出厂 click-A | 字节一致 |
| `sound_slots.py` 槽位库烟雾测试 | PASS |
| `verify_a9m3_sound_boot_offline.py` 扩展（v3 槽位/接线/门桩） | 34+6+15 项 PASS |
| `build_csnd_wiring.py selftest` 门桩执行 | 3/3 PASS（Unicorn 实跑门桩） |
| **菜单行 6 真机渲染（WBI3 标记方案）** | ✓ 2026-10-31 实测 |

## 贡献与修改守则

1. 任何修改先 `menu_rows.py audit` / `package_bodydata.py verify`，通过后再动数据。
2. 补丁一律走"完整输入 SHA-256 → 固定窗口 → 完整输出 SHA-256"的三段校验。
3. 真机操作遵守 docs/01 的顺序：备份 → census → preflight（只读）→ apply → 冷启动 → verify → （异常时）revert。

## 许可证

本仓库中由本项目贡献者编写的源代码、脚本、构建工具和文档，除另有说明外，均以 [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html) 发布，详见 [`LICENSE`](LICENSE)。

仓库中引用、调用或由工作区外部项目提供的组件仍受其各自许可证约束。原厂固件、相机内置资源、密钥、签名材料和其他第三方专有内容不属于本项目的 GPLv3 授权范围。

## 免责声明

本项目用于固件格式研究、离线分析和开发者自有设备上的实验。固件修改、补丁构建和写入操作可能导致设备无法启动、数据丢失、功能异常或硬件损坏。使用者应在操作前制作并验证完整备份，确认输入文件来源和校验值，并自行承担使用本项目产生的后果。

本项目按现状提供，不对适用性、稳定性、兼容性或特定用途作任何明示或默示保证。项目贡献者不对设备损坏、数据丢失、服务中断或其他直接或间接损失承担责任。本项目与 Sony Corporation 及其关联公司没有隶属、授权或认可关系。

请遵守设备、固件、外部项目和所在地适用的许可条款。请勿在未明确取得权利的设备、固件或文件上使用本项目，也请勿将原厂专有文件、密钥或签名材料提交到本仓库。

## 外部项目致谢

本项目的研究、分析和构建流程参考或使用了以下外部项目与工作区组件，感谢相关作者和维护者：

- [Erlla/sony-a7m4-custom-firmware](https://github.com/Erlla/sony-a7m4-custom-firmware) 提供 A7M4 自定义固件研究路线和补丁组织方式的参考。
- `a7c2-fl23-research/src/fl23` 提供 USB 传输层，用于 worker 安装链。
- `a7c2-v3.0.2` 提供 fwtool 密钥库和 shutter_sound 编解码能力。
- `a9m3-qemu/scripts/probe` 提供 appFw 菜单结构解析器。
- `a9m3-fw-analysis` 提供容器、引导流程和根文件系统分析资料。
- `pyelftools`、`pycryptodome`、`numpy` 与 `Unicorn` 为 ELF 解析、密码学运算、数值处理和离线模拟验收提供基础能力。

上述项目和 Python 依赖的许可证以其各自仓库、发行包或随附许可文件为准。本仓库不重新声明或替换这些外部项目的许可证。
