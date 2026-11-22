# SSH 持久化（2222）与 RAM 验证通道

状态：**已真机验证**（2026-10-31 夜）。相机 4.00，WBI3 新加载 + nflasha7
`setup_console` 钩子，开机自动起 2222 sshd；不再需要 jiritsu USB。

## 1. 为什么不用 `/etc/profile`

`init2` 的 `setup_console` 最后是：

```sh
while true; do $TTYCMD; done
```

`getty -l /bin/ash ... linux` 的 argv[0] 不是 `-ash`/`--login`，busybox 不保证
sourcing `/etc/profile`。实测 `/etc/profile` 里的启动块没有执行。

## 2. 定案：`setup_console` 前置一行

nflasha7（ext2 ro，5,222,400 B）的 `/sbin/initrc/setup_console` 在 `while true`
前插入：

```sh
echo SETUPCON > /tmp/setupconsole.ran
/bin/sh /etc/rc.sshd > /tmp/rc.log 2>&1
```

`/etc/rc.sshd`（vfat `/etc`，持久）：

```sh
#!/bin/sh
mkdir -p /tmp_wbshd/sshd /var/run/sshd
cp /etc/ssh/ssh_host_ecdsa_key.vfat /tmp_wbshd/sshd/key
chmod 600 /tmp_wbshd/sshd/key
/usr/sbin/sshd -f /etc/ssh/sshd_config.custom -p 2222 -E /tmp/sshd.log
```

- 主机键私钥放 `/etc/ssh/ssh_host_ecdsa_key.vfat`（vfat 只能 0644，作为**数据副本**）；
- 启动时复制到 `/tmp_wbshd`（tmpfs，可 0600），sshd 才接受；
- `sshd_config.custom`：`Port 2222`、`HostKey /tmp_wbshd/sshd/key`、
  `AuthorizedKeysFile /etc/ssh/authorized_keys`、`MaxSessions 10`、`UsePAM no`；
- `/etc/passwd` root shell `/bin/sh`。

## 3. 关键：WBI3

nflasha5 头 4 字节必须是 `WBI3`，否则相机会从暖启动快照恢复，**盘上 rootfs
补丁不进入运行态**。本轮实测：

- WBI2：`setup_console` 补丁不执行，2222 不起；
- 将 nflasha5 头改为 `WBI3` + 刷入改好的 nflasha7 → 开机 `/tmp/setupconsole.ran`
  出现、2222 起、`/tmp_wbshd/sshd/key` 0600。

## 4. 刷写方法（二选一）

### A. fastboot（推荐，5 MB）

```sh
fastboot flash nflasha7 nflasha7_ssh.img
# nflasha5 头改 WBI3 后：
fastboot flash nflasha5 nflasha5_wbi3.img
fastboot reboot
```

### B. jiritsu raw block（无 RP2040）

本轮已验证：只改 `setup_console` 的 2 个数据块 + inode size，写入前校验原块，
写入后读回一致（status=0）。但 `/` 不能 remount rw，必须 raw 写。

## 5. 使用

```sh
ssh -p 2222 -o IdentitiesOnly=yes -i ~/.ssh/a9m3_ed25519 root@192.168.3.223
```

相机 WiFi IP 可能变化；以 `ping 192.168.3.223`/`ip neigh` 为准。  
`/etc` 持久，`/tmp_wbshd` 每次开机重建；sshd 由 `setup_console` 拉起。

## 6. 回滚

重刷官方 nflasha7（5,222,400 B）即可移除 setup_console 钩子；`/etc/rc.sshd`
可留在 vfat 不影响原厂（不被原厂读取）。

## 7. 2026-10-31 夜间实测补充（重要）

- WBI3 + 改好的 nflasha7 **第一次**启动：2222 自动起，`/tmp/setupconsole.ran`
  出现，`/tmp_wbshd/sshd/key` 0600，root shell 成功。SSH 方案本身可行。
- 但后续一次重启后 2222 消失；WBI3 可能在关机/唤醒路径被重写为 WBI2，
  或 rootfs 钩子未在每次启动执行。**当前还不是“永久”状态。**
- 若要真正持久：把 `. /etc/rc.sshd` 放进 **每次启动必走的路径**（或改
  WBI 快照/加载器），不能只依赖一次性 WBI3 新加载。
- 相机无网络时优先断电重开；RP2040 可重新推 fastboot payload。

## 8. 定案：自包含 nflasha7（2026-10-31 22:0x）

`/etc` 在恢复分区后可能被重置，因此最终版把 SSH 所需全部放进 **nflasha7**：

- `/sbin/ssh_host_ecdsa_key`（0600）
- `/sbin/authorized_keys`
- `/sbin/sshd_config`（HostKey 指向 `/tmp_wbshd/sshd/key`，`ForceCommand /bin/sh`）
- `/sbin/initrc/sshd_start`
- `/sbin/initrc/setup_console` 调 `sshd_start`

实测：刷入 + WBI3 + `fastboot reboot` 后 2222 自动起；再次 `reboot` 后仍起。
不再依赖 `/etc`/`/etc/passwd`，也不依赖 jiritsu。

非交互执行：

```sh
printf 'echo OK; exit\n' | ssh -T -p 2222 -i ~/.ssh/a9m3_ed25519 root@192.168.3.223
```

分区备份：`backups/ssh-fixed/`（nflasha5/7/10/15 + SHA256SUMS + README）。
