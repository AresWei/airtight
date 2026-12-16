# macOS 方案

[English](../macos.md) | **简体中文**

> 适用：macOS 12 及以上（Intel / Apple Silicon）。kill switch 兼容系统自带的 bash 3.2，不需要安装任何依赖。
> 客户端菜单名称会随版本变化，下文以功能描述为准。

## 推荐组合

| 客户端 | 内核 | 使用 Airtight 配置 | kill switch | 说明 |
|---|---|---|---|---|
| **Clash Verge Rev**（推荐） | mihomo | 全局扩展配置（Merge） | `--config auto` | 开启 TUN 时会自动把系统 DNS 改为公网地址，正好满足劫持条件 |
| Clash Party | mihomo | 覆写（YAML），设为全局 | `--config auto` | 首次开启 TUN 需要授权 |
| FlClash | mihomo（0.9.5 及更早）、Concord（0.9.6 起） | 覆写 / 导入配置 | `--config auto` | 注意它的 DNS 覆写开关 |
| 裸 mihomo（launchd） | mihomo | 直接作为 config.yaml | `--config auto` | 进阶用户 |
| sing-box（官方 App 或命令行） | sing-box | 用 `-t sing-box` 生成，或从[应用](app.md)一键导入 | `--config 文件`（`auto` 能找到正在运行的命令行内核） | 直连网站需要内核以 root 运行 |

## 三步上手

<p align="center"><img src="../images/zh/how-it-works.svg#gh-light-mode-only" alt="工作原理" width="100%"><img src="../images/zh/how-it-works-dark.svg#gh-dark-mode-only" alt="工作原理" width="100%"></p>
<p align="center"><sub><b>工作原理。</b>左：代理正常运行，应用流量经 TUN 进入内核，再从第一跳节点出去。右：内核被杀，TUN 随之消失。没有 Airtight 时，应用会回落到物理网卡、暴露真实 IP；有 Airtight 时，网卡上的防火墙不放任何流量出去。<br><b>图例：</b>绿色＝受保护的路径或被放行的流量 · 红色＝泄漏或被拦截的流量 · 灰色虚线＝已经停止的组件。</sub></p>

```bash
# 1. 在客户端中导入 config/zh-CN/topologies/ 下你选的拓扑，开启 TUN，然后：
sudo ./killswitch/macos/airtight.sh detect     # 确认识别到内核、配置文件
sudo ./killswitch/macos/airtight.sh doctor     # 先看系统层面有哪些隐患

# 2. 启用 kill switch，并安装开机兜底
sudo ./killswitch/macos/airtight.sh up --config auto
sudo ./killswitch/macos/airtight.sh install

# 3. 检测
python3 check/airtight_check.py --kill-cmd "sudo pkill -9 -f verge-mihomo"
```

规则以 pf 锚点 `com.apple/250.Airtight` 加载，**不修改 `/etc/pf.conf`**，系统升级也不会把它冲掉。

<p align="center"><img src="../images/zh/killswitch-commands.svg#gh-light-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"><img src="../images/zh/killswitch-commands-dark.svg#gh-dark-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"></p>
<p align="center"><sub><b>kill switch 命令。</b>上排按从左到右的顺序执行一次；下排是日常会用到的命令。粗体为 Linux / macOS 命令，灰色为 Windows 对应写法。Windows 防火墙规则重启后自动保留，因此没有 install 这一步。</sub></p>

**在自己电脑上实测。** 开启 kill switch 后运行 `sudo ./killswitch/macos/airtight.sh selftest`，它会绕开 TUN、直接从网卡往外连，数一数漏出去几次，不改任何东西。结果为 0 说明保护有效；有连出去的会逐条列出。默认试 1.1.1.1 和 1.0.0.1 的 80 端口，可用 `--to IP:端口` 指定；故意放行的地址（节点、局域网、引导 DNS）会跳过。kill switch 关着时它拒绝运行，因为连通了就会暴露真实地址。

**守护会自己实测。** 装了守护（`guard-install`）以后，每当网络变了（换 Wi-Fi、地址或默认路由变化）、电脑从睡眠中唤醒、或守护刚把规则恢复，它等一次检查（5 秒）后悄悄跑一遍同样的 `selftest`。结果写在 `guard.json` 旁边的 `selftest.json`（`{"time","why","blocked","out"}`），`status` 会显示，应用里也能看到；有漏出时会写一条警告。它只在 kill switch 开启且没有暂停时运行，不改任何东西，`down` 会清掉它。

## kill switch 放行什么、拦什么

<p align="center"><img src="../images/zh/killswitch-rules.svg#gh-light-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"><img src="../images/zh/killswitch-rules-dark.svg#gh-dark-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"></p>
<p align="center"><sub><b>kill switch 放行与拦截。</b>每行是一类出站流量；绿色 ✓＝放行，红色 ✗＝拦截。三列分别是各系统上实现这一行的规则或集合，名称与 <code>status</code> 输出及防火墙界面里看到的一致。</sub></p>

随时可以用 `sudo ./killswitch/macos/airtight.sh status` 查看规则，或执行 `sudo pfctl -a com.apple/250.Airtight -sr`。

**直连的网站**（所在国家的网站，或人在国内时的国内网站）由代理内核自己打开。pf 放行 root 发出的连接，只要内核以 root 运行（开启 TUN 时客户端会通过特权辅助程序启动它），这些网站照常可用；你的应用以普通用户运行，仍被拦截。`doctor` 会显示内核以哪个用户运行。`--no-core-direct` 连 root 也拦截。落地节点对所有程序（包括内核）始终拦截。

## 客户端设置要点

### Clash Verge Rev
1. **设置 → TUN 模式**：开启，并按提示授权。
2. **订阅 → 全局扩展配置**：粘贴 Airtight 生成的 YAML。
3. Verge 在 macOS 上开启 TUN 时会把系统 DNS 改成一个公网地址。这是有意为之：只有发往公网的 DNS 查询才会进入 TUN 被劫持。**不要手动改回路由器地址。**
4. 如果设置中有 **DNS 覆写**且处于开启状态，请关闭它，或保持与 Airtight 一致。

### Clash Party / FlClash
- 开启 TUN，把 Airtight 配置设为全局覆写。
- 关闭客户端自带的「接管 DNS」或「DNS 覆写」，或者把它们改成与 Airtight 一致：默认上游用海外 DoH，开启 `respect-rules`，国内域名单独走国内 DoH。
- 如果客户端**不会**自动修改系统 DNS，请手动把系统 DNS 设为公网地址，原因见下表第一行。

## macOS 特有的泄漏路径

| 泄漏路径 | 原因 | Airtight 的处理 | 你还可以做 |
|---|---|---|---|
| **系统 DNS 指向路由器** | 发往局域网地址的查询走局域网路由，不进入 TUN，直接问运营商 | 封锁发往局域网的 53/853。代价是解析会失败，从"静默泄漏"变成"明显断网"，便于发现 | 系统设置 → 网络 → 详细信息 → DNS，改为公网地址，例如 `223.5.5.5` |
| iCloud 专用代理（Private Relay） | Safari 等流量先进入 Apple 中继，出口与代理不一致 | `doctor` 会提醒 | Apple ID → iCloud → 专用代理：关闭 |
| 「限制 IP 地址跟踪」 | 部分系统流量会改走 Apple 中继 | — | Wi-Fi 详细信息中关闭 |
| IPv6 自动配置 | 节点大多只有 IPv4，IPv6 直连运营商 | kill switch 启用后只放行局域网 IPv6 | 网络设置中将 IPv6 设为「仅本地链接」 |
| 互联网共享 / 虚拟机 NAT | 共享出去的流量 | pf 的 out 规则同样作用于这部分流量，已覆盖 | — |
| 浏览器安全 DNS、WebRTC | 同 Windows | 配置中封锁 DoH 与 853 端口 | 浏览器中关闭安全 DNS，用扩展限制 WebRTC |

## 日常操作

系统语言为中文（`zh_*` 区域设置）时提示自动显示中文；否则可执行 `sudo AIRTIGHT_LANG=zh ./airtight.sh …`。

| 场景 | 命令 |
|---|---|
| 机场更新了节点 IP | `sudo ./airtight.sh refresh` |
| 酒店 / 机场 Wi-Fi 认证页 | `sudo ./airtight.sh pause 120` |
| 暂时关闭 | `sudo ./airtight.sh down` |
| 查看状态 | `sudo ./airtight.sh status` |

## 只放行内核自己的 TUN、其他 VPN、可信网络

**只放行内核自己的 TUN。** 配置里开启了 TUN 时，`up` 会读出它，只放行这一个 TUN（按 mihomo 给它的地址，因为 utun 编号会变），其他 VPN 或来路不明的 TUN 网卡无法绕过代理。配置里没有 `tun:` 段时，和以前一样接受任意 TUN 名称，`up` 会提示。`--tun 名称` 额外放行一张网卡，`--any-tun` 恢复旧行为。

**和其他 VPN 共存。** `--allow-vpn 主机`（可重复）让那个 VPN 连上它的服务器；它自己的网卡用 `--tun 名称` 放行。其余流量仍被拦截，落地节点即使写进去也照样拦截。

**只在家里放行局域网。** 加 `--trusted-lan` 后，局域网（打印机、NAS、路由器管理页）只在你标记过的网络上放行；网络按路由器的 MAC 地址识别。在咖啡馆、酒店等其他网络上，局域网也会被封锁。换网络时，守护只在 Up 时保存的两套规则之间切换。

```bash
sudo ./airtight.sh up --config auto --trusted-lan
sudo ./airtight.sh trust 家里          # 标记当前网络；untrust 取消，networks 列出
```

**每次 Up 都会用的设置：策略文件。** `policy set 键 值` 把设置存进 `/Library/Application Support/Airtight/policy`（属于 root，所有人可读），之后每次 `up`、`refresh` 和开机都会把它加到你输入的参数上。键：`trusted-lan on|off`、`any-tun on|off`、`allow-vpn "主机 主机"`、`tun "网卡 网卡"`；值为 `off` 或空表示删除该键，`policy` 查看，`policy reset` 删除整个文件。不属于 root 或其他人可写的策略文件会被忽略。桌面应用的开关和助手用的是同一个文件。修改从下次 `up` 或 `refresh` 起生效；加上 `--apply`，保护开着时会立即重建规则（桌面应用就是这样做的，所以改一次设置只输一次密码）。

```bash
sudo ./airtight.sh policy set trusted-lan on
sudo ./airtight.sh policy set allow-vpn "vpn.example.com"
sudo ./airtight.sh refresh             # kill switch 开着时立即生效
```

## 守护与助手（可选）

**守护：规则被改动时自动恢复。** LaunchDaemon `dev.airtight.guard` 每 5 秒检查一次 kill switch：规则缺失或被其他程序、防火墙工具改动时，重新应用你上次开启时的规则。它只用 Up 或 Refresh 时保存的内容，不做 DNS 查询、不加新地址，所以只会恢复或收紧，不会放宽。它不会自行开启 kill switch：执行 Down 之后它什么都不做。Pause 即使进程被结束，也会按时恢复。最近一次结果写在 `/Library/Application Support/Airtight/guard.json`，桌面应用会显示。

```bash
sudo ./airtight.sh guard-install      # 卸载：sudo ./airtight.sh guard-uninstall
```

**助手：开启、关闭、暂停不再弹出密码框。** 默认关闭。一个 sudoers 文件 `/etc/sudoers.d/airtight`（经 `visudo` 校验）允许这一个用户执行 `/Library/Application Support/Airtight/bin/` 里属于 root 的副本，参数只能是 `up --config auto`、`up --config auto --no-core-direct`、`down`、`pause 120`、`refresh`、`status`、`guard`、`trust` 或 `untrust`（仅当前网络，不带名称或地址）。桌面应用只在已安装的副本与应用内置的脚本逐字节一致时才使用它，否则照旧请求管理员权限。不开任何网络端口。

```bash
sudo ./airtight.sh helper-install --user "$USER"      # 卸载：sudo ./airtight.sh helper-uninstall
```

## 断网后如何恢复

```bash
sudo pfctl -a com.apple/250.Airtight -F all          # 清空 Airtight 规则
sudo launchctl bootout system /Library/LaunchDaemons/dev.airtight.killswitch.plist   # 取消开机兜底
```
