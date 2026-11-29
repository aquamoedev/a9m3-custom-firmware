# ILCE-9M3 4.00：历史 AP 与 CP 恢复材料核验

参照物是用户报告刷入后拍摄、取景和回看恢复，但没有自定义色彩启用项的 [AP 库管理版](ap-native-controls.md)。该描述来自此前的实机反馈；本次没有连接相机。

在仓库根目录执行 `wsl -d Ubuntu-22.04 -- python3 tools/audit_look_recovery.py`。脚本从三个只读分区文件系统逐一读取 `/lib/appFw.so` 和该版本的 68 个横／竖菜单资源。基线整分区摘要固定为 `e422f4ba456285a5a9de74b0190af6b98876e2ae80b3821c23bedf8b18b6423b`，内部 69 项也逐项与散文件核对。其他 AP 分区仅计算整文件摘要。输出 JSON 中缺少的分区是 null。

| 目录（相对 output） | 本地分区 | 分区 15 主程序 SHA-256 | 与基线相同的菜单资源 |
|---|---|---|---:|
| a9m3-ap-library（参照） | 15 | fa34509a158b97d5d5ec48043fca6a8b44633a06155e3063fd8ffd9ded777dc4 | 68/68 |
| live-backup | 5、7、8、15 | 81a40044a4a2f5ec498a3666d0ba4c1a9256d9ec9fa4cceb08227e42ea6d211d | 0/68 |
| pre-clut-backup | 5、8、15 | 9d6b74deb2e661b317a459ce37913c1acdb6bf9d90ac8d0a2391c3265d6905f0 | 0/68 |

因此这两组的差异至少涉及主程序和菜单文件内容。不是仅因镜像文件系统元数据不同。此结果不判定历史版本能否拍摄，也不证明拼合不同时间的备份能还原一个一致状态。

**CP 归档。** `../a9m3-unbrick/backups/nor_full_64M.bin` 与相邻的首段、六个中段和尾段逐字节相同；覆盖 67,108,864 字节，整片 SHA-256 为 `3ac7499345e2e292a25bc14967ba2f25fc62e24da29c75861034b467eb43c642`。这是同一归档及其分片之间的核验，不能算两次机身采样。原厂 CP 程序区及历史扇区的专项核验另见 `tools/audit_cp_backup.py`。

**恢复路径。** [加载介质记录](../../a9m3-looks-port/analysis/CP_LOAD_PATH_FINDING.md)区分了 FAT 暂存区与实际运行程序的 OSPI-NOR。现有[原厂更新器分析](../../a9m3-fw-analysis/docs/08-updater.md)识别出独立更新代理，但没有证实它在普通 CP app 无法启动时仍然可用。[既往恢复报告](../../a9m3-unbrick/recovery-all-official-20261025/final-report.md)列出的是 AP 分区；[另一次读回](../../a9m3-looks-port/analysis/RESTORE-2026-10-30.md)核对的是暂存文件。两者均不包含“确认普通 CP app 启动失败 → 完整还原本机物理 NOR → 恢复后读回一致”的记录。

现有材料不能充当当前机身的刷前备份，也不能放行完整版。工程中保留研究组件及 AP 参照物，不生成或发布可刷 CP 产物。

**正常启动中的读取与控制权交接（本地解包，Sol + IDA MCP）。** 本次单独核对原厂 `0750_nor_loader/loader_nor.tar_unpacked/loader_nor.bin`（SHA-256 `5887ce4e6ca5fe1acdf6b675457f70e9798c61686f1d62c95190158855c96b22`）。这是 AArch64 loader，不是 AP 系统中的更新脚本或 ARM32 CP app。以下数字均为临时分析库中的文件偏移，基址取零。

在 `On seq` 步骤表中能辨认出正常启动步骤、NOR 加载 `cpapp-b.bin` 的调用，以及相邻的 `Wait for KERNEL` 和 `Jmp2 Kernel` 回调。完成回调在 0x9998 从完成记录 +8 取 64 位地址，再存入启动上下文 +8；下一回调在 0x957C 读回同一字段。0x8A00–0x8A04 经 ELR_EL3 和 ERET 使**执行 loader 的本核**转入运行时提供的 AArch32 入口。这里没有固定读到 0x108000，也没有证明此次交接释放另一颗核。日志中的 CP 文件名不能为这个入口定身份。

相较于仅看更新脚本，现在有了 loader 的正常步骤表和地址传递证据；冷上电何时选该表、谁填写完成记录、该地址是否属于从 NOR 读取的这份 CP，仍未闭合。反例是完成记录指向另一个 AArch32 启动段：现有后两步同样成立。FAT 读回、NOR 离线内容和模拟 CP 构建 ID 都不能排除它，也不能作为独立恢复记录。

索尼美国支持文档 00341218（ILCE-9M3 System Software Update Ver. 4.00，2025-10-30）给出的安装文件是 1,116,352,984 字节的 BODYDATA.DAT。其更新入口要求相机能显示版本菜单并确认更新；针对卡上数据复制异常的处置也是重新准备原厂包。文档没有说明普通 CP app 无法启动时，如何访问、还原并核对这台机身的物理 NOR。即使本地有同名同尺寸文件，也不能把这条官方更新流程计作独立恢复试验。
