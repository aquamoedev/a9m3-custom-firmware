# ILCE-9M3 4.00 照片 LUT：交付核对（2026-11-30）

**实机验收失败，停用 6483264 双分区候选。** 机主报告：同时刷入 [分区 15 和 8](../output/photo-look-experimental/6483264/images.json) 后，移动滤镜光标预览颜色无变化；确认选择后拍摄无法保存，无法进入相册。此次没有设备日志、刷后读回或实际运行的 CP 标识；也未确认卡上文件是否已写入。以下记录仍表示打包前的离线证据。

按打包提交检查：`ap_ui_dispatch.c:159` 的 `ui_queue_preview` 丢弃预览提交返回值；同文件 `a9clut_ui_close_selector` 的组合构建也未等待确认任务结果，就退出选择界面。`ap_ipc_worker.c` 的 PREVIEW 和 COMMIT 对有效槽位都进入 `apply_slot`，经过同一 CP 激活路径。光标移动和菜单退出不能证明请求被接受、CP 应答或普通取景已用表。这解释了为何界面看不出失败，不能定位曝光后保存或回看失败的环节。恢复参照见[历史 AP 与 CP 恢复材料](photo-look-recovery.md)；不把归档分区 8 当成本次刷前备份。

现有产物不能组成同一提交的可刷完整版。下面三个目录是不同交付物，不能把第一行的分区与后两行的程序拼在一起使用。

| 产物与清单 | 本次从磁盘复核 | 已证明的范围 |
|---|---|---|
| [原生微调 AP：8932a78](../output/native-still-controls/8932a78/partition.json) | 分区 15 文件 847,249,408 字节，SHA-256 `288f9faeef4fd04714c742cb0e79549a50e84bec6a86889652a941ec2ea1cfc1`；散文件中 68 份菜单与构建清单一致 | 已打包的 AP 候选，保留快门声；只应用八项原生微调，未搭配 CP，未实机验收 |
| [组合研究组件：6483264](../output/research/photo-look-components/6483264/verification.json) | AP 程序 `297fff20290cace551171c4b190c8827b44952065b6a774df2c65efc4ffdebfa`；CP 程序 `a38a2cc307f658850eb0e627007cc13a89f45e4077ffccfb921b29043aaffcc7`；68 份菜单与构建清单一致 | AP/CP 回放与等待页回归。记录中模拟器返回了构建 ID，机身应答为空。无设备镜像，不含镜头连拍解锁 |
| [逐张照片任务适配器：28ebb47](../output/research/photo-task-owner/28ebb47/verification.json) | 独立研究 ELF 870,196 字节，SHA-256 `42a336720293f2aa1215e6ead37eb22a04c090b66e66344cb4ad4cb08e994b8d` | 已知配方归属后，逆序处理保留各自设置；FL3 可否决绑定。没有把原厂调用点重定向到这个 ELF，不是上行 CP 程序的一部分 |

核对范围：`output/native-still-controls/*/partition.json` 的 7 份记录均无 CP 镜像，均明确未验证照片和取景 LUT；`output/research/photo-look-components/*/verification.json` 的 15 份记录均无设备镜像、未实机测试。其中 8 份明确记载未验证普通 EVF 像素、主 JPEG 像素及 CP 安装恢复，其余 7 份没有这些字段。缺项不计作通过。另有 4 份独立任务适配器验证记录。

曝光归属尚未闭合：对相同的原厂设置包，ACROS、Velvia 和不应该使用 LUT 的状态都可能成立。[任务分析与反例](a7m4-photo-owner-comparison.md)区分了实际的原厂读写与夹具提供的配方身份。普通 EVF、主 JPEG 的完整用表和[两路各自的 ST 强度基准](photo-look-split-and-gamma.md)也未验证。

刷写交付还缺少一项独立证据：[现有恢复材料](photo-look-recovery.md)中，64 MiB NOR 归档本次复算为 `3ac7499345e2e292a25bc14967ba2f25fc62e24da29c75861034b467eb43c642`。它证明备份文件存在且内容与记录一致，但不能证明普通 CP 程序不启动时仍能还原物理 NOR。AP 分区读回、CP 暂存文件匹配和模拟器运行成功都不能替代这项证据。当前交付止于研究组件；不需要机主通过试刷来检验这个假设。
