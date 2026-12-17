# PilotApi CP 专用记录 v2

适用于 ILCE-9M3 4.00 的配对实验构建。当前版本支持一块 4096 字节的 CP 端易失记录，CP 初始化时清零。它可用于模块交换自有状态。原厂 CP 内存、代码、LUT 数据和系统分区不属于该记录。物理地址写入仍禁用。

## 使用约定

- 使用配对构建的 Pilot 发行库，调用方所在进程须已经加载匹配的 AP 组件。单独运行的 SSH 程序没有该组件。镜像不会自动启动测试或写入数据。
- 单一所有者调用 `pilot_a9m3_open(PILOT_A9M3_CP_RECORD)`，检查 ABI、结构长度、`PILOT_FEATURE_CP_RECORD` 和 `cp_mem`。默认 `open(0)` 保留只读行为。单独构建的通用库不包含配对信息。
- 确认 `PILOT_FEATURE_CP_RECORD_V2` 后，`cp_mem->read`、`write`、`patch` 的第一个参数为逻辑键 `PILOT_CP_RECORD_KEY + offset`。记录内偏移从 0 到 4095，长度在 1 到 `PILOT_CP_RECORD_BYTES - offset` 之间，未覆盖的字节保持原值。`patch` 要求所选区间与 expected 完全一致。旧版 v1 只支持起始偏移为零、长度不超过 1024 的请求。
- 每段上传至多 1024 字节。CP 在备用数组上按序接收各段，仅在最后一段到齐且整个更新区间 CRC32 正确时切换版本。首段重新开始时丢弃之前未完成的暂存内容。V2 写操作码与旧版不同。
- 检查 `PILOT_FEATURE_CP_RECORD_ASYNC` 后可用相同键提交 `write_async` 和 `patch_async`。两者入队时复制输入，按 FIFO 顺序执行。队列最多等待 16 项，另有 1 项可以在执行。队列满或线程创建失败时返回 `SYSTEM`，入队失败无回调。入队成功仅表明接收任务，最终结果由工作线程调用可选回调报告，用户上下文须存活至回调返回。
- 同步读写和关闭只在普通工作线程调用，避免阻塞界面或消息接收线程。读回每帧最多 12 字节，满长写入会产生多次消息往返。同步调用和异步队列之间没有先后保证，依赖前序结果时先等回调。单一所有者关闭前撤表，停止提交并等待在途同步调用结束。关闭会等待已接收任务和回调结束，回调内禁止关闭。
- 每次操作先检查 CP 构建 ID。配对不符或 CP 未初始化时返回 `DISABLED`。记录版本变化或预期值不符返回 `CONFLICT`。同值跳过提交。更新在备用数组完成，CP 校验 CRC32 后切换版本，AP 根据应答版本逐字节回读。
- 应答丢失时更新可能已经生效。`IO` 会停用本次会话的记录接口。先关闭，重新打开后读取实际值，避免盲目重复写入。

## 离线复验

使用项目 Python 环境。在仓库根执行以下命令，`<folder>` 为组合构建生成的组件目录。仿真调用实际配对库的 ABI 表，并运行已打包的 AP 和 CP 指令。动态加载器、互斥量、时钟与消息传递由测试环境模拟。双处理器仿真把工作线程安排在关闭等待时执行，独立的主机测试使用真实线程，检查队列满、输入复制、回调、错误停用和重新打开。

```text
python -B -m unittest discover -s tests -p "test_pilot_*.py" -v
python -B tests/test_cp_build_id.py <folder>
python -B tests/audit_pilot_record.py <folder> --previous output/research/photo-look-components/0a2b15f
```

未提交的工作区可运行 `python -B build_a9m3_combined.py` 生成 `build-*` 组件目录。在 WSL 仓库根运行 `python3 -B tools/package_selector_ap.py --candidate <build-目录名> --with-cp-staging`，以已核对的 a0eb855 FAT 容器封装配对组件。发布元数据保留 `source_commit: null` 和组件清单摘要。生成的 `nflasha15` 是 AP 分区，`nflasha8` 仅为 CP FAT 暂存分区。两份文件都不代表物理 NOR 已更新。旧 CP 与新 AP 不匹配时，依赖 CP 的照片风格功能也可能受影响。当前验证未覆盖真实传输延迟、机身启动、实际拍摄或硬件安装。
