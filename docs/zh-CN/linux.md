# Linux 方案

[English](../linux.md) | **简体中文**

> 适用：使用 nftables 的发行版（Debian 11+、Ubuntu 20.04+、Fedora、Arch 等）。
> 同时适合桌面和无头服务器（家庭服务器、开发机、VPS）。

## 推荐组合

| 使用方式 | 内核 | 使用 Airtight 配置 | kill switch | 说明 |
|---|---|---|---|---|
| **Clash Verge Rev**（桌面） | mihomo | 全局扩展配置（Merge） | `--config auto` | 开启 TUN 需要授权或安装服务 |
| Clash Party / FlClash（桌面） | mihomo | 覆写（YAML），设为全局 | `--config auto` | 注意客户端自带的 DNS 覆写开关 |
| **裸 mihomo + systemd**（服务器 / 进阶） | mihomo | 直接作为 config.yaml | `--config auto` | 最稳定，推荐给无头机器 |

## 三步上手

<p align="center"><img src="../images/zh/how-it-works.svg" alt="工作原理" width="100%"></p>

```bash
# 1. 导入拓扑并开启 TUN，然后：
sudo ./killswitch/linux/airtight.sh detect
sudo ./killswitch/linux/airtight.sh doctor

# 2. 启用 kill switch，并安装开机兜底（systemd，早于网络启动）
sudo ./killswitch/linux/airtight.sh up --config auto
sudo ./killswitch/linux/airtight.sh install

# 3. 检测
sudo python3 check/airtight_check.py --kill-cmd "pkill -9 -f mihomo"
```

## 裸 mihomo + systemd（服务器推荐）

```bash
sudo install -d /etc/mihomo
python3 tools/airtight_gen.py profiles/chain.toml -o /etc/mihomo/airtight.yaml
# 把机场订阅写成 proxy-providers，或直接把 proxies 合并进 /etc/mihomo/config.yaml
```

```ini
# /etc/systemd/system/mihomo.service
[Unit]
Description=mihomo
After=network-online.target airtight-killswitch.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

`Restart=always` 负责缩短中断时间，kill switch 负责在中断期间不让流量漏出去，两者配合使用。

## Linux 特有的泄漏路径

| 泄漏路径 | 原因 | Airtight 的处理 | 你还可以做 |
|---|---|---|---|
| **Docker / Podman / libvirt 容器与虚拟机** | 它们的流量走 **FORWARD** 链，只防 OUTPUT 会漏掉 | 默认同时接管 FORWARD 链（`--no-forward` 可关闭，不建议） | — |
| **系统 DNS 指向路由器** | systemd-resolved 或 NetworkManager 把查询发往网关，走局域网路由，不进 TUN | 封锁发往局域网的 53/853；`doctor` 会指出 | `resolvectl dns <网卡> 223.5.5.5`，或在 NetworkManager 中设为公网 DNS 并勾选"忽略自动获取的 DNS" |
| systemd-resolved 的 DNS over TLS | 853 端口直连，绕过 TUN | 853 端口已封锁；`doctor` 会提醒 | 在 `resolved.conf` 中设置 `DNSOverTLS=no` |
| IPv6 | 节点大多只有 IPv4 | 只放行局域网 IPv6 | `sysctl net.ipv6.conf.all.disable_ipv6=1` |
| ufw / firewalld 共存 | 多套防火墙同时存在，执行顺序容易被误解 | Airtight 使用独立的 `inet airtight` 表，与它们互不覆盖：任何一套规则丢弃的包都不会发出去 | `status` 查看计数，确认规则在生效 |
| 远程 SSH 会话 | 担心启用后把自己锁在外面 | 放行入站连接的回包（`ct direction reply`），已有和新建的入站 SSH 都不受影响 | 首次在远程机器上启用前，先用 `pause 60` 演练一次 |

## 日常操作

| 场景 | 命令 |
|---|---|
| 机场更新了节点 IP | `sudo ./airtight.sh refresh` |
| Wi-Fi 认证页 | `sudo ./airtight.sh pause 120` |
| 暂时关闭 | `sudo ./airtight.sh down` |
| 查看状态与丢包计数 | `sudo ./airtight.sh status` |
| 查看被拦截的连接 | `journalctl -k | grep airtight-` |

## 断网后如何恢复

```bash
sudo nft delete table inet airtight
sudo systemctl disable --now airtight-killswitch.service
```
