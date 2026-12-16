# Linux 方案

[English](../linux.md) | **简体中文**

> 适用：使用 nftables 的发行版（Debian 11+、Ubuntu 20.04+、Fedora、Arch 等）。
> 同时适合桌面和无头服务器（家庭服务器、开发机、VPS）。

## 推荐组合

| 使用方式 | 内核 | 使用 Airtight 配置 | kill switch | 说明 |
|---|---|---|---|---|
| **Clash Verge Rev**（桌面） | mihomo | 全局扩展配置（Merge） | `--config auto` | 开启 TUN 需要授权或安装服务 |
| Clash Party / FlClash（桌面） | mihomo（FlClash 0.9.6 起为 Concord） | 覆写（YAML），设为全局 | `--config auto` | 注意客户端自带的 DNS 覆写开关 |
| **裸 mihomo + systemd**（服务器 / 进阶） | mihomo | 直接作为 config.yaml | `--config auto` | 最稳定，推荐给无头机器 |
| sing-box（命令行 / systemd） | sing-box | 用 `-t sing-box --linux` 生成 | `--config auto` | `--linux` 会加上 `route.default_mark`，kill switch 才会放行直连网站；`doctor` 会检查 |

## 三步上手

<p align="center"><img src="../images/zh/how-it-works.svg#gh-light-mode-only" alt="工作原理" width="100%"><img src="../images/zh/how-it-works-dark.svg#gh-dark-mode-only" alt="工作原理" width="100%"></p>
<p align="center"><sub><b>工作原理。</b>左：代理正常运行，应用流量经 TUN 进入内核，再从第一跳节点出去。右：内核被杀，TUN 随之消失。没有 Airtight 时，应用会回落到物理网卡、暴露真实 IP；有 Airtight 时，网卡上的防火墙不放任何流量出去。<br><b>图例：</b>绿色＝受保护的路径或被放行的流量 · 红色＝泄漏或被拦截的流量 · 灰色虚线＝已经停止的组件。</sub></p>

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

<p align="center"><img src="../images/zh/killswitch-commands.svg#gh-light-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"><img src="../images/zh/killswitch-commands-dark.svg#gh-dark-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"></p>
<p align="center"><sub><b>kill switch 命令。</b>上排按从左到右的顺序执行一次；下排是日常会用到的命令。粗体为 Linux / macOS 命令，灰色为 Windows 对应写法。Windows 防火墙规则重启后自动保留，因此没有 install 这一步。</sub></p>

**在自己电脑上实测。** 开启 kill switch 后运行 `sudo ./killswitch/linux/airtight.sh selftest`，它会绕开 TUN、直接从网卡往外连，数一数漏出去几次，不改任何东西。结果为 0 说明保护有效；有连出去的会逐条列出。默认试 1.1.1.1 和 1.0.0.1 的 80 端口，可用 `--to IP:端口` 指定；故意放行的地址（节点、局域网、引导 DNS）会跳过。kill switch 关着时它拒绝运行，因为连通了就会暴露真实地址。

**守护会自己实测。** 装了守护（`guard-install`）以后，每当网络变了（换 Wi-Fi、地址或默认路由变化）、电脑从睡眠中唤醒、或守护刚把规则恢复，它等一次检查（5 秒）后悄悄跑一遍同样的 `selftest`。结果写在 `guard.json` 旁边的 `selftest.json`（`{"time","why","blocked","out"}`），`status` 会显示，应用里也能看到；有漏出时会写一条警告。它只在 kill switch 开启且没有暂停时运行，不改任何东西，`down` 会清掉它。

## kill switch 放行什么、拦什么

<p align="center"><img src="../images/zh/killswitch-rules.svg#gh-light-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"><img src="../images/zh/killswitch-rules-dark.svg#gh-dark-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"></p>
<p align="center"><sub><b>kill switch 放行与拦截。</b>每行是一类出站流量；绿色 ✓＝放行，红色 ✗＝拦截。三列分别是各系统上实现这一行的规则或集合，名称与 <code>status</code> 输出及防火墙界面里看到的一致。</sub></p>

随时可以用 `sudo ./killswitch/linux/airtight.sh status` 查看规则（会同时列出拦截过数据包的规则），或执行 `sudo nft list table inet airtight`。

**直连的网站**（所在国家的网站，或人在国内时的国内网站）由代理内核自己打开。生成的配置设置了 `routing-mark: 6666`，kill switch 放行带这个标记的数据包；只有特权进程能设置标记，普通应用仍被拦截。使用自己的配置时请加上 `routing-mark: 6666`，缺少时 `doctor` 会提示。`--no-core-direct` 可关闭这项放行。落地节点对所有程序（包括内核）始终拦截。

## 裸 mihomo + systemd（服务器推荐）

```bash
sudo install -d /etc/mihomo
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml -o /etc/mihomo/airtight.yaml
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

系统语言为中文（`zh_*` 区域设置）时提示自动显示中文；否则可执行 `sudo AIRTIGHT_LANG=zh ./airtight.sh …`。

| 场景 | 命令 |
|---|---|
| 机场更新了节点 IP | `sudo ./airtight.sh refresh` |
| Wi-Fi 认证页 | `sudo ./airtight.sh pause 120` |
| 暂时关闭 | `sudo ./airtight.sh down` |
| 查看状态与丢包计数 | `sudo ./airtight.sh status` |
| 查看被拦截的连接 | `journalctl -k | grep airtight-` |

## 只放行内核自己的 TUN、其他 VPN、可信网络

**只放行内核自己的 TUN。** 配置里开启了 TUN 时，`up` 会读出它，只放行这一个 TUN（按名称），其他 VPN 或来路不明的 TUN 网卡无法绕过代理。配置里没有 `tun:` 段时，和以前一样接受任意 TUN 名称，`up` 会提示。`--tun 名称` 额外放行一张网卡，`--any-tun` 恢复旧行为。

**和其他 VPN 共存。** `--allow-vpn 主机`（可重复）让那个 VPN 连上它的服务器；它自己的网卡用 `--tun 名称` 放行。其余流量仍被拦截，落地节点即使写进去也照样拦截。

**只在家里放行局域网。** 加 `--trusted-lan` 后，局域网（打印机、NAS、路由器管理页）只在你标记过的网络上放行；网络按路由器的 MAC 地址识别。在咖啡馆、酒店等其他网络上，局域网也会被封锁。换网络时，守护只在 Up 时保存的两套规则之间切换。

```bash
sudo ./airtight.sh up --config auto --trusted-lan
sudo ./airtight.sh trust 家里          # 标记当前网络；untrust 取消，networks 列出
```

**每次 Up 都会用的设置：策略文件。** `policy set 键 值` 把设置存进 `/etc/airtight/policy`（属于 root，所有人可读），之后每次 `up`、`refresh` 和开机都会把它加到你输入的参数上。键：`trusted-lan on|off`、`any-tun on|off`、`allow-vpn "主机 主机"`、`tun "网卡 网卡"`；值为 `off` 或空表示删除该键，`policy` 查看，`policy reset` 删除整个文件。不属于 root 或其他人可写的策略文件会被忽略。桌面应用的开关和助手用的是同一个文件。修改从下次 `up` 或 `refresh` 起生效；加上 `--apply`，保护开着时会立即重建规则（桌面应用就是这样做的，所以改一次设置只输一次密码）。

```bash
sudo ./airtight.sh policy set trusted-lan on
sudo ./airtight.sh policy set allow-vpn "vpn.example.com"
sudo ./airtight.sh refresh             # kill switch 开着时立即生效
```

## 守护与助手（可选）

**守护：规则被改动时自动恢复。** systemd 服务 `airtight-guard` 每 5 秒检查一次 kill switch：规则缺失或被其他程序、防火墙工具改动时，重新应用你上次开启时的规则。它只用 Up 或 Refresh 时保存的内容，不做 DNS 查询、不加新地址，所以只会恢复或收紧，不会放宽。它不会自行开启 kill switch：执行 Down 之后它什么都不做。Pause 即使进程被结束，也会按时恢复。最近一次结果写在 `/etc/airtight/guard.json`，桌面应用会显示。

```bash
sudo ./airtight.sh guard-install      # 卸载：sudo ./airtight.sh guard-uninstall
```

**助手：开启、关闭、暂停不再弹出密码框。** 默认关闭。一个 sudoers 文件 `/etc/sudoers.d/airtight`（经 `visudo` 校验）允许这一个用户执行 `sudo -n /usr/local/sbin/airtight`，参数只能是 `up --config auto`、`up --config auto --no-core-direct`、`down`、`pause 120`、`refresh`、`status`、`guard`、`trust` 或 `untrust`（仅当前网络，不带名称或地址）。桌面应用只在已安装的副本与应用内置的脚本逐字节一致时才使用它，否则照旧请求管理员权限。不开任何网络端口。

```bash
sudo ./airtight.sh helper-install --user "$USER"      # 卸载：sudo ./airtight.sh helper-uninstall
```

## 断网后如何恢复

```bash
sudo nft delete table inet airtight
sudo systemctl disable --now airtight-killswitch.service
```
