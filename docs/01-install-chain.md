# 目标 1 · A9M3 打包/签名/安装链

状态：**容器编解码器离线全字节验收通过；包签名层已破解并可验证/重签；worker 安装链整合完成。**
日期：2026-10-30 · 对象：ILCE-9M3 4.00（`BODYDATA.DAT` = `657f501c…`）

A9M3 的"安装链"有两条互补的路线，本仓库把两条都补齐了：

| 路线 | 载体 | 用途 | 状态 |
|---|---|---|---|
| **SD 更新包路线**（打包/签名） | `BODYDATA.DAT`（UFU + k8 + RSA） | 生成官方更新器接受的完整固件包；换机/救砖/全量安装 | 编解码与签名离线验收通过；自定义包**未上真机**，换公钥更新器**未实现** |
| **root worker 路线**（安装） | USB 传输 + `/tmp/jiritsu` 暂存 + root worker | 单文件/字节窗口的精确安装、还原、读回 | 真机多次验证（此前会话） |

本仓库的菜单/快门声音工作走的是**第二条**：直接改 `nflasha15` 里的
`appFw.so` 与资源银行，不经过更新器，因此**与包签名无关**。第一条路线的
签名层现已完全解开（§3），但那属于"打包整机固件"的能力，不是改菜单的前提。

## 1. 容器格式（本仓库新破解并实现的部分）

`BODYDATA.DAT` = UFU 容器包裹 CXD90057_k8 加密的 UDTRFIRM 镜像。之前的分析
（a9m3-fw-analysis/docs/14）解决了 k8 密钥与流定位，但没有可执行的打包工具，
头部校验算法也标记为"待验"。本次把这些全部闭环，工具为
[`package_bodydata.py`](../package_bodydata.py)：

```
0x0000  UFU 头: \x89UFU\r\n\x1a\n + u32 版本 4
0x000C  "DATV" 节 (12 B)          0x0018  "PROV" 节 (12 B)
0x0024  "UDID" 节: u32 计数 + 17×8B USB ID
0x00B4  u32 BE: 长度/偏移字段（语义未确认，原样复制）
0x00B8  "FDAT" + u32 LE 长度字段（语义未确认，原样复制）
0x00C0  12 B 不透明头部（原样复制）
0x00CC  k8 加密流:
          [0:496)   = AES-128-ECB(key_aes, UDTRFIRM[12:508])
          [496:尾)  = AES-256-CBC(key_cxd90057_k8, IV)，明文 =
                      UDTRFIRM[508:] 以 1024 B 块插入分帧
        块 = { u16 sum; u16 size; chunk[size & 0x7FFF]; pad }
          sum  = sum16le(size ++ chunk ++ 0xFF×pad) & 0xFFFF
          pad  = 1020 - chunk 长度（存储为 0xFF，最后一块用 end 位 0x8000）
尾区    IV (16 B) @ 节尾-0x110；**RSA-2048 签名 (256 B) @ 节尾-0x100**；
        u32 不透明；u32 BE 版本；"DEND"；u32 BE crc32(文件[0:节尾])
```

UDTRFIRM（解密后的镜像，即 `unpacked/a9m3_fw/firmware.fdat`）：

```
512 B 头（fwtool FdatHeader；校验和 = crc32(字节 12..512)，小端存储）
fs 区 @512   = updater.img（SquashFS，0x132000 B）
固件 @0x132200 = firmware.tar（142 项，含 nflasha3/5/7/8/15 分区镜像）
```

关键实证（全部可在 `verify` 里复现）：

* **流省略 UDTRFIRM[0:12]**（魔数+头校验和），解密流从版本字段开始 ——
  这就是 docs/14 记录的"首 12B 魔数+CRC 隐含"，本次给出了精确语义。
* **头校验和 = crc32(UDTRFIRM[12:512])，小端存储**（`d5ea733b` 字节序实测定案）。
* **块分帧的 size 字段是可变的**：镜像前段全部是 1020 B 块（早期采样据此
  误判为固定节奏），尾部收短；最后一块带 0x8000 结束位，pad 补齐到 1024 B 块。
* **pad 求和按 0xFF**（fwtool BlockCrypter 惯例）：最后一块
  `sum=0x8144 = 0x822C − 232×1`，其中 232 = 464 B pad 的字数 —— 这一条是
  打包方向最后一块拼图。
* **DEND 前的 u32 = crc32(文件[0:节尾])，大端存储**（`0x16a610e8` 定案）。
* **IV 在 FDAT 节尾 -0x110 处**（`721eea3f 98d8b829 5b04eaa6 5ffdf0bf`），
  与 fwtool 读取约定一致；fwtool 的解析器直接可用（`fwtool.sony.fdat`）。
* **节尾 -0x100 处的 256 B 就是包签名**（此前记为"不透明尾区"）：RSA-2048 /
  PKCS#1 v1.5 / SHA-256，覆盖 `[0xBC, 节尾-0x100)`。用 initrd 里的
  `VerificationKey.pem` 验原厂包为 VALID，四种邻域偏移全部 INVALID（§3.1）。

## 2. 验收记录（本仓库可复现）

```powershell
# 解密方向：1,111,991,296 B 全量解密并与解包 fdat 逐字节比对
package_bodydata.py verify --bodydata ..\firemware\a9m3\BODYDATA.DAT `
                           --fdat ..\unpacked\a9m3_fw\firmware.fdat
#  → chunks parsed: 1090187 / UDTRFIRM image: 1111991296 B / fdat byte-exact: YES

# 打包方向：把同一 fdat 重新加密回 BODYDATA.DAT 并自解密回读比对
package_bodydata.py pack --fdat ..\unpacked\a9m3_fw\firmware.fdat `
                         --reference ..\firemware\a9m3\BODYDATA.DAT `
                         --out output\BODYDATA.roundtrip.DAT
#  → round-trip: PASS
```

`pack` 输出与原厂 `BODYDATA.DAT` 的最终对比：**SHA-256 完全一致**
（重打包输出 `657f501c1645b3b7826d3965194bf46e0c8991f49314a944c9376706ee46edfa`
== 原厂）。调试过程中确认的最后两处语义：块 pad 在明文里以 **0xFF** 存储
（与求和规则一致，fwtool BlockCrypter 惯例）；DEND 尾校验为大端 crc32。
至此解密与加密两个方向都达到全字节精确。

```powershell
# 签名方向（本仓库 2026-10-30 新增）：原厂包对机内公钥验签
package_bodydata.py signature --bodydata ..\firemware\a9m3\BODYDATA.DAT `
    --public-key <initrd 解包目录>\etc\VerificationKey.pem `
    --expect-key-sha256 be79b3323d7d92dff52175fc6d12825d73cfc68c32e4fcbca5c7d36fc04bdf10
#  → signed range [0xbc, 0x428a30cc) = 1116352528 B / signature: VALID

# 信任根复算（21 项断言：公钥指纹、四库文件哈希、两个门函数哈希、请求号站点）
check_updater_trust.py --initrd-root <initrd 解包目录>
#  → 21/21 checks passed
```

重签的自验收用一次性测试密钥对完成（测试私钥不保留）：

```powershell
package_bodydata.py resign --bodydata ..\firemware\a9m3\BODYDATA.DAT `
                           --private-key <测试私钥> --out output\resigned.DAT
package_bodydata.py signature --bodydata output\resigned.DAT --public-key <测试公钥>
#  → VALID ；换回厂商公钥 → INVALID
```
与原厂包逐字节差异 **258 B**：256 B 签名 + 4 B DEND crc（其中 2 B 巧合相同）。

## 3. 打包/签名语义

### 3.1 五层校验（2026-10-30 补齐第 5 层）

| 层 | 算法 | 覆盖 | 工具支持 |
|---|---|---|---|
| UDTRFIRM 头校验和 | crc32，小端 | 头 512 B（fs 表） | ✅ 重算 |
| k8 加密 | AES-128-ECB + AES-256-CBC（密钥见 fwtool 常量） | 全部内容 | ✅ 加解密 |
| 块帧校验 | sum16le（size+chunk+0xFF pad） | 每个块 | ✅ 重算 |
| DEND 尾校验 | crc32 大端 | 文件 [0:节尾) | ✅ 重算 |
| **包签名** | **RSA-2048 / PKCS#1 v1.5 / SHA-256** | **[0xBC, 节尾−0x100)** | ✅ **`signature` 验证 + `resign` 重签** |

签名域是**容器里的密文**，不是解密后的 fdat：`[0xBC, sec_end − 0x100)` 共
1,116,352,528 B，从 FDAT 载荷首字节一直到 IV 之后（IV 也被签名覆盖），256 B
RSA 签名字段紧贴在 IV 之后、节尾之前。实测边界（原厂包）：

```
[0xBC, 0x428a30cc)  → 签名 VALID（0x428a30cc = 签名域结束 = 签名起点）
起点前移 (0x00/0xB0/0xB4/0xB8)  → 全部 INVALID
终点不含 IV                     → INVALID
```

即：头部 `0x00–0xBB`（UFU 头 + DATV/PROV/UDID 等节）**不在签名域内**，签名域
覆盖从 FDAT 载荷到 IV 的全部密文，之后的 256 B 签名本身与 DEND crc 不在域内。
DEND crc32 覆盖签名，所以重签必须连带重算尾 crc（`resign` 自动处理）。

### 3.2 信任根：initrd 里的公钥

```
nflasha1.bin (FAT)
└── /boot/initrd.img  (SquashFS 4.0)
    ├── /etc/VerificationKey.pem      ← 验签公钥
    └── /usr/lib/libsdfileinputupdaterapi.so
        /usr/lib/libseninputupdaterapi.so
        /usr/lib/libupdaterapi.so
        /usr/lib/libuudfileinputupdaterapi.so   ← 读该 PEM 的四个库
```

| 项 | 值 |
|---|---|
| PEM 文件 SHA-256 | `8281413b5607446939613e07d020b2c7d8ee2371349099de56bc8288f7be0a43` |
| 公钥 DER SHA-256 | `be79b3323d7d92dff52175fc6d12825d73cfc68c32e4fcbca5c7d36fc04bdf10` |
| 与 A7M4 6.02 对比 | **同一把厂商公钥**（DER 指纹完全相同） |

四个库都以动态符号导出 `Updater::SignatureVerification::verifyKey(char const*)`
与 `VerifySignature(verify_info_t, char const*)`，并导入 `RSA_verify` + `SHA256`。
机器码里另能定位到跨处理器请求常量 `0x025906BE` 的 `movz/movk` 立即数
（与 A7M4 逆向记录中的"公钥真实性检查"请求号一致），说明 **A9M3 也保留了
"公钥自身真实性"这一层检查**，不是单纯比对 PEM 内容。

完整证据落在 [profiles/a9m3-400-updater-verifykey.json](../profiles/a9m3-400-updater-verifykey.json)
（每个库的整文件 SHA-256、`verifyKey` 的 VA/文件偏移/函数体 SHA-256、请求号
站点偏移）。A9M3 的四个 `verifyKey` 函数体哈希中，`libuudfileinputupdaterapi.so`
的那一个与 A7M4 6.02 **逐字节相同**，另外三个不同——所以 A7M4 的
`updater.json` 白名单**不能原样复用到 A9M3**。

### 3.3 A7M4 方法 1 在 A9M3 上的对应物（未实现）

要让 A9M3 官方更新器接受自签包，必须同时改**信任的两半**：

1. `/etc/VerificationKey.pem` → 换成自己的公钥；
2. 四个库的 `verifyKey` 入口 → `00 00 80 52 C0 03 5F D6`（`mov w0,#0; ret`），
   跳过"公钥真实性"检查。包自身的 RSA 校验**保留**。

写入口是 `nflasha1` 的 FAT + SquashFS 重打包 + `p1chksum` 重算 MD5
（`p1chksum` 是纯文本 md5 清单，无签名——a9m3-recovery docs/04 已实证）。

可达性证据（2026-10-30）：`nflasha1` 在更新器环境里由 `setup_nflash.sh` 从
`/dev/cnflashaN` 映射出 `/dev/nflashaN`；主系统的 `appFw.so` 只引用
`nflasha23/30/6`，**完全不碰 nflasha1**。A9M3 的 nflasha1 分区容量
25,100,288 B 与 A7M4 的 `cnflasha1` 完全一致，而 A7M4 的免 fastboot 工具正是
用同一类 Jiritsu root worker 读写它——所以"root worker 能不能改 nflasha1"取决于
主系统是否暴露 `cnflasha1` 设备节点，这一点**未验证**。本仓库目前**只备齐了
偏移与函数哈希证据，没有实现写入器**。

### 3.4 不换公钥的变体：直接补 `VerifySignature`（A7M4 免 fastboot 法的等价物）

A7M4 仓库里还有一条**不换公钥**的路线（`no-fastboot-install`，工具 1.00）：
官方 PEM 和四个 `verifyKey` 全部保留，只把同一批库里的
`SignatureVerification::VerifySignature`（A7M4 6.02 偏移 `0xABF0`）入口改成
`mov w0,#0; ret`，让**验签结果**返回成功；DAT 里的原厂 256 B 签名字节照抄不动。
配合 `SDUUDConditionChecker::isVersionOK` 返回真与 `RVchk4PI::chkFirmInfo_before`
的两处局部版本放行，即可安装同版本/自改内容的包。官方签名与内容不再匹配，
但接收端已经不看这个结论。

A9M3 的对应偏移（本次实测，四个库入口字节与 A7M4 6.02 **完全相同**）：

| 库 | `verifyKey` | `VerifySignature` | 入口 8 B（原版） |
|---|---:|---:|---|
| `libsdfileinputupdaterapi.so` | `0xAAA0` | **`0xACE8`** | `fd7bbba9fd030091` |
| `libseninputupdaterapi.so` | `0x52CC` | **`0x5514`** | 同上 |
| `libupdaterapi.so` | `0x133D4` | **`0x1361C`** | 同上 |
| `libuudfileinputupdaterapi.so` | `0x95AC` | **`0x97F4`** | 同上 |

四个函数体 SHA-256 已记入 `profiles/a9m3-400-updater-verifykey.json`，可用
`check_updater_trust.py` 复算。这条路同样需要写 nflasha1，同样要处理"装完之后
的新 p1 成为下一轮接收端"的问题。

### 3.5 服务模式不是验签旁路

`mode5`（SD 更新）/`mode7`（内部 FAT）只是**数据源切换**，两者最终都调用同一套
安装执行体（`sdfileinput.elf` / `uudfileinput.elf` → `updater.img` 的
`config.xml` 编排），签名检查照跑。a9m3-recovery 的 mode7 成功案例之所以成立，
是因为它装的是**未改动的原厂包**，且 `fix_mode7g.sh` 先改了 nflasha1 的
`execute_ufp.sh`（把 FIRM 参数指向 tmpfs 里的真文件）——改的是"包从哪来"，
不是"要不要验签"。所以**服务模式本身不能替代换公钥（或补 `VerifySignature`）**。

### 3.6 自定义固件的完整打包流程（含重签）

```powershell
# 1) 从原厂 fdat 复制一份，在 0x132200 处原位等尺寸替换修改后的 tar 内容
package_bodydata.py pack --fdat output\firmware.patched.fdat `
                         --reference ..\firemware\a9m3\BODYDATA.DAT `
                         --out output\BODYDATA.custom.DAT
#    → 输出会按实际内容给出 signature 状态：流字节未变 → UNCHANGED；
#      变了 → STALE（需重签）
# 2) 用自备私钥重签（只改签名域 + DEND crc，其余字节原样复制）
package_bodydata.py resign --bodydata output\BODYDATA.custom.DAT `
                           --private-key local\my-keys\updater-private.pem `
                           --out output\BODYDATA.signed.DAT
# 3) 用机内 initrd 的 PEM 核验（自签包这里必然 INVALID——这正是要换公钥的原因）
package_bodydata.py signature --bodydata output\BODYDATA.signed.DAT `
                              --public-key local\initrd\VerificationKey.pem
# 4) 用自备公钥核验（应 VALID）
package_bodydata.py signature --bodydata output\BODYDATA.signed.DAT `
                              --public-key local\my-keys\updater-public.pem `
                              --expect-key-sha256 <自备公钥 DER SHA-256>
```

`resign` 的离线验收（2026-10-30，测试密钥对）：重签版对自备公钥 VALID、
对厂商公钥 INVALID；与原厂包的差异**只有 258 B**（256 B 签名 + 4 B DEND crc，
但有 2 B 恰好相同），其余 1.1 GB 逐字节一致。

`BODYDATA.signed.DAT` 只有两条路能进机：
- **卡槽 1 / 官方"版本/软件更新"** —— 前提是机内更新器已换成信任自备公钥的版本
  （§3.3，未实现）；
- **救砖线 mode5/mode7** —— 同样跑官方安装器，同样验签（a9m3-recovery 的
  mode7 成功案例用的是**未改动的原厂包**，不是绕过验签）。

未确认语义的两个 u32（0xBC、DEND 前的 `0x41963710`）在**等尺寸**替换下不影响；
`pack` 强制要求内容与参考包等尺寸（改 tar 中文件必须原位等尺寸）。**等尺寸是
本工具的安全边界，不是可选项**——0xBC 是签名域首字节、也是 FDAT 长度字段，
变尺寸会让签名域与长度字段同时失配。

### 3.7 四条安装路线的取舍

| 路线 | 验签 | 需要改 nflasha1 | 真机状态 |
|---|---|---|---|
| **root worker**（本仓库主用） | **完全不过**（不走更新器） | 否 | ✅ 多次验证 |
| 官方 SD 更新（换公钥版更新器） | 过（自签有效） | 是 | ❌ 未实现 |
| 官方 SD 更新（补 `VerifySignature` + 原签名） | 结论被短路 | 是 | ❌ 未实现 |
| 救砖 mode5/mode7 | 过（仍是厂商签名） | 是（initrd 钩子） | ✅ 原厂包实证 |

改菜单/快门声音**不需要**动更新链：这两项都是 appFw/nflasha15 内的字节窗口，
root worker 直接写入即可（docs/02 §4、本节 §4）。换公钥更新器的价值在于"一次
打包、全量安装、可给第二台机器用"，不是本项目的必要条件。

**结论（回答"改菜单是否必须用替换公钥的固件包"）**：

- **不必须**。本项目的菜单/快门声音全部落在 `nflasha15` 的文件内容里，用
  root worker 写盘，更新器完全不参与，因此既不验签也不看公钥。
- **服务模式也不行**（如果只走服务模式、不改任何更新器代码）：mode5/mode7 仍
  调用同一套带验签的安装体，只改了"包从哪来"。要装自改包，必须先改 nflasha1
  的信任配置（换公钥 **或** 补 `VerifySignature`），而这两条都还没实现写入器。
- 换公钥包只在"用官方更新器整机安装自定义固件"时才需要；它比 root worker
  多出的能力是**不依赖 USB Jiritsu 服务**，代价是要动 25 MB 的更新器分区。


## 4. root worker 安装链（真机已验证）

传输层复用 A7C2 FL23 研究的 USB 会话：worker（`installer.so`，root 身份）经
`/tmp/jiritsu` 暂存加载，固定三段式协议：

```
intent.json → 相机执行 → report.json + result.raw
mode 0 = 只读核验（preflight）   mode 1 = 写入   mode 2 = 还原
```

本仓库保留的执行器（全部"先 mode 0、后 mode 1"，绝不重试未知结果）：

| 脚本 | 用途 |
|---|---|
| `run_a9m3_worker.py` | 程序/组件 worker（appFw/cpapp 窗口替换） |
| `run_a9m3_boot_file_worker.py` | 新建/删除 `/usr/lib`、`/usr/share` 下文件 |
| `run_a9m3_inplace_file_worker.py` | 等尺寸窗口改写（保持 inode，前后 SHA-256 校验） |
| `read_a9m3_file.py` | 只读读回 |
| `a9m3_camera_census.py` | 全机与原厂差异清点 |
| `backup_a9m3.py` | 全量备份 |
| `watch_a9m3_service.py` | 服务窗口监听 |

已迁移的现成 worker（`artifacts/workers/`，哈希锁定）：boot hook 文件 worker、
AP 启动桩 worker、manbo 音频 worker。菜单安装/还原 worker 由
`menu_install.py build` 生成到 `build/menu-install-04/`（本仓库已生成并随
仓库分发）。

**安装顺序守则**（违反会导致半成品事务无法重放）：

```
backup → census → preflight(mode 0) → apply(mode 1) → 冷启动 → verify(读回)
→ 异常时按"先 appFw 后资源"的相反序 revert → 再冷启动
```

## 5. 与 A7M4 路线的对应关系

| A7M4（Erlla） | A9M3（本仓库） |
|---|---|
| BODYDATA.DAT + 官方更新器（免 Fastboot 路线） | `package_bodydata.py` + `signature`/`resign`；换公钥更新器未实现 |
| 方法 1：换公钥 + 补 `verifyKey` | §3.3，偏移/哈希已备齐，写入器未实现 |
| 免 fastboot 工具 1.00：补 `VerifySignature` + p1 补丁 | §3.4，偏移已备齐，写入器未实现 |
| Fastboot + RP2040 刷机线 | 无对应（A9M3 用 root worker 路线） |
| 配方 = COPY/ADD 增量 + 全量哈希 | 菜单补丁 = 固定窗口 + 全量哈希（`patch.json`） |
| `verify-resources` | `menu_state.py`（读回分类 stock/patched/superseded） |

## 6. 已知边界

1. **自定义 BODYDATA.DAT 未上真机**：容器层与签名层验收都是确定性的（字节精确），
   但更新器对两个未确认 u32 的消费方式没有实证。首包上真机前先在
   `--demo`/模拟路径核对，并准备 mode7 救砖（a9m3-recovery）。
2. **换公钥/补验签的写入器未实现**：`nflasha1` 的 FAT+SquashFS+p1chksum 重打包
   链路已由 a9m3-recovery 的 initrd 钩子脚本证明可行，但那是救砖线的
   fastboot 工具；本仓库的 root worker 没有 nflasha1 访问代码，主系统是否暴露
   `cnflasha1` 也未验证（§3.3）。
3. **热启动镜像问题**：worker 只改盘上文件；运行中的 `im.elf` 从
   `/tmp_wbshd` 快照恢复时，RELRO 数据页保持旧重定位结果（docs/02 §6），
   因此所有依赖数据补丁生效的操作都要冷启动（拔电池）验证。
4. `pack` 的等尺寸强制：变尺寸打包需要先确认 0xBC 与 `0x41963710` 两个
   u32 的语义（更新器反汇编，a9m3-fw-analysis 模块 8）。0xBC 已知是签名域
   首字节兼 FDAT 长度字段，改写它会同时让签名与长度失配。
