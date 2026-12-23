# M4-1D 当前 Sync 指针修复

## 现场反馈对应关系

`af23-m41d-fix/90632c7-m41d-fix` 将 `0x016BEBA0` 指向的 Sync 强制等同于
`0x017C9D00`。优先级审计显示，这个 holder 会在拍摄任务中切到同步副本，
副本同样包含 `+0x848` 的 AF-C 优先级。旧守卫读不到副本时会回退到原生模式，
因此可以出现 AF 优先级仍能走普通追焦、均衡优先级却停在固定焦点标记的分裂。

## 新候选

构建器是 `tools/build_lens_afc_route2_m41d_syncptr_fix.py`，产物位于
`build/af24-syncptr-fix/90632c7-syncptr-fix`。

- 逻辑镜像 SHA-256 `f287c1d5a12d741734725fe53b276e1a3f72a9a537ac42cf4350a5f547289ac3`
- OSPI 交换镜像 SHA-256 `b05f48a421e08c1c43894723d9f23d99c4bff49dbadebac1227b316f2fe785ee`
- 相对 C5R 仍只改 `0x00211000`、`0x00B8A000`、`0x00BEE000`
- 只放宽优先级读取。第三方镜头、M 值、120/60 cadence、1D 阻塞和 Release-only M4 条件均保留

新守卫从 `[0x016BEBA0]` 读取当前 Sync，再取 `current_sync + 0x848`。空指针直接拒绝，
不会再访问固定主 Sync。AF `0` 和均衡 `2` 走 Mode 1 与普通 `0x34` 跟焦链，释放 `1`
继续走 M4-1D 快支。

## 验证边界

离线回归覆盖主 Sync 和同步副本两种指针，相关 6 个用例通过。仓库全量 `test_lens_afc_route2*.py`
还有 4 个既有测试因为缺少历史 `output/lens-afc-route2/90632c7` 文件而无法导入，
与本候选的字节和路径回归无关。

这个候选没有改变 AF 优先级的 C5R 预算和等待链，所以它针对的是均衡档固定焦点标记。
AF 优先级的连拍速度仍可能受 6/14 ms 预算、FocusWait 和实际镜头 ACK 时序限制，
不能从离线结果承诺 120 fps。镜像仍标记为 `hardware_ready=false`，下一轮真机应先对比
AF、均衡各三串的照片时间戳、每张焦点标记和实际帧间隔。
