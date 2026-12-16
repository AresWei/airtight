<p align="center"><img src="docs/images/social-preview.png" alt="Airtight：代理可以崩，真实 IP 不会漏" width="100%"></p>

# Airtight · 密不透风

[English](README.md) | **简体中文**

<p align="center">
<a href="https://github.com/AresWei/airtight/releases/latest"><img src="https://img.shields.io/github/v/release/AresWei/airtight?color=0E7A6B&label=release" alt="最新版本"></a>
<a href="https://github.com/AresWei/airtight/actions/workflows/ci.yml"><img src="https://github.com/AresWei/airtight/actions/workflows/ci.yml/badge.svg" alt="CI：端到端泄漏测试"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/AresWei/airtight?color=13283B" alt="MIT 许可证"></a>
</p>

> 给代理客户端加一层**系统级**防泄漏：DNS 不泄漏、出口不漂移、断连不回落、进程被杀也不裸奔。

## 三步上手

1. **安装桌面应用**（Windows、macOS、Linux）。用下面一行命令安装，或者到[发布页](https://github.com/AresWei/airtight/releases/latest)下载。命令会用发布页的校验和核对下载的文件。应用没有代码签名，用浏览器下载的话，第一次打开时系统会提示一次（[怎么点](docs/zh-CN/app.md)）。

   ```powershell
   irm https://raw.githubusercontent.com/AresWei/airtight/main/app/install.ps1 | iex      # Windows，PowerShell
   ```
   ```bash
   curl -fsSL https://raw.githubusercontent.com/AresWei/airtight/main/app/install.sh | bash   # macOS、Linux
   ```
2. **生成配置并导入**。回答四个问题（你在哪里、希望网站看到哪个国家、有没有落地、用哪个 App），点**导入**：FlClash、Clash Verge Rev、Clash Party 一键导入，iPhone 上的 Shadowrocket 扫二维码导入。订阅链接只留在你的电脑上。
3. **打开防护**。在**保护**页打开 kill switch，再跑一次泄漏测试。之后代理就算崩溃或被关掉，在它恢复之前，任何应用都没法绕过它上网。

<p align="center"><img src="docs/images/zh/app-protect.png#gh-light-mode-only" alt="桌面应用的保护页：kill switch 已开启，实测 2 次全部被拦截、0 次漏出，守护在运行" width="100%"><img src="docs/images/zh/app-protect-dark.png#gh-dark-mode-only" alt="桌面应用的保护页：kill switch 已开启，实测 2 次全部被拦截、0 次漏出，守护在运行" width="100%"></p>
<p align="center"><sub><b>保护页</b>：已开启，刚跑完一次实测（状态为模拟数据）。由 <code>tools/readme_shots.mjs</code> 渲染。</sub></p>

**不装任何东西，30 秒自查**：开着代理打开[泄漏检测页](https://areswei.github.io/airtight/check/?lang=zh)（iPhone 的 Safari 也能用）。如果结果是“有泄漏”，把配置贴进[配置体检](https://areswei.github.io/airtight/audit/?lang=zh)，它会指出是哪一行导致的。两者都只在你的浏览器里运行。

市面上的分流规则（Clash / Mihomo / Shadowrocket 配置）都只活在客户端进程里——进程崩溃或被杀，TUN 路由随之消失，系统会**静默回到直连**。Airtight 把兜底放到操作系统防火墙，并用脚本把每一项防护变成可以实测的结果。

| 泄漏场景 | 常见根因 | Airtight 的做法 | 所在层 |
|---|---|---|---|
| DNS 泄漏 | 海外域名被国内 DNS 解析；fallback 并发查询；浏览器内置 DoH/DoT 绕过 | 海外 DoH 为默认上游并经代理发出（`respect-rules`），国内 DoH 仅白名单；不用 fallback；封 853 与常见 DoH 域名 | 配置 |
| 出口不一致 | url-test 自动漂移；本地解析与出口地域不符；IPv6 直连 | 敏感服务固定节点；fake-ip + 嗅探让远端解析；彻底关闭 IPv6 | 配置 |
| 断连回落直连 | 代理组里放了 `DIRECT`；代理组为空（节点没匹配上或订阅加载失败）时被 mihomo 默认当作直连 | 所有代理组都**不含** DIRECT，并设置 `empty-fallback: REJECT`；节点全挂 = 请求失败 | 配置 |
| 进程被杀 / 崩溃 | TUN 路由随进程消失 | 物理网卡出站白名单（nftables / pf / Windows 防火墙），只放行节点与局域网 | **系统** |
| 开机空窗 | 代理启动前的几秒已经在直连 | systemd / LaunchDaemon / 持久化防火墙规则，开机即阻断 | **系统** |

## 工作原理

<p align="center"><img src="docs/images/zh/how-it-works.svg#gh-light-mode-only" alt="代理正常运行与被杀时的流量对比" width="100%"><img src="docs/images/zh/how-it-works-dark.svg#gh-dark-mode-only" alt="代理正常运行与被杀时的流量对比" width="100%"></p>
<p align="center"><sub><b>工作原理。</b>左：代理正常运行，应用流量经 TUN 进入内核，再从第一跳节点出去。右：内核被杀，TUN 随之消失。没有 Airtight 时，应用会回落到物理网卡、暴露真实 IP；有 Airtight 时，网卡上的防火墙不放任何流量出去。<br><b>图例：</b>绿色＝受保护的路径或被放行的流量 · 红色＝泄漏或被拦截的流量 · 灰色虚线＝已经停止的组件。</sub></p>

## 目录

```
profiles/zh-CN/*.toml               中文拓扑描述（直连 / 链式 / 中转 / 多落地 / 多层链 / 海外 / 全局出境），复制一份改成你的
profiles/*.toml                     同样这些拓扑的英文版（英文组名与注释）
tools/airtight_gen.py               拓扑生成器：profile → 完整的 mihomo / Shadowrocket 防泄漏配置
tools/regen.sh                      重新生成全部预设
config/zh-CN/topologies/*.yaml      各预设的 mihomo YAML（中文组名）
config/zh-CN/scripts/*.js           各预设的 mihomo 覆写脚本（FlClash / Verge）
config/zh-CN/shadowrocket/*.conf    各预设的 Shadowrocket 配置
config/…                            以上配置的英文版
killswitch/linux/airtight.sh        nftables，支持 systemd 开机兜底
killswitch/macos/airtight.sh        pf 锚点，不改 /etc/pf.conf，支持 LaunchDaemon
killswitch/windows/airtight.ps1     Windows Defender 防火墙，规则持久化
check/airtight_check.py             泄漏检测（仅标准库，三端通用）
docs/                               分系统方案（Windows / macOS / Linux）与场景方案
```

## 你在哪里，决定配置怎么写

<p align="center"><img src="docs/images/zh/regions.svg#gh-light-mode-only" alt="三种地区设置：默认国内分流、国内全局出境、海外用户日本出口" width="100%"><img src="docs/images/zh/regions-dark.svg#gh-dark-mode-only" alt="三种地区设置：默认国内分流、国内全局出境、海外用户日本出口" width="100%"></p>
<p align="center"><sub><b>你在哪里，网站看到的是哪里。</b>每行是一种 <code>[region]</code> 设置。深色框＝你和你所在的地方；青色边框＝代理节点及其地区；右侧标签是网站看到的地区；灰色小字是对应的设置。<br><b>图例：</b>青色实线＝经代理 · 琥珀色虚线＝直连，由代理内核自己发出，kill switch 会放行。</sub></p>

profile 里的 `[region]` 说明你在哪里、哪些流量直连：

| 键 | 取值 | 作用 |
|---|---|---|
| `home` | `CN`（默认）· `US` `UK` `CA` `AU` `DE` `FR` `JP` `KR` `SG` `HK` `TW` | 你所在的国家。`CN`：节点域名用国内 DoH 解析，国内网站按完整的 `geosite:cn` 列表识别。其他国家：用 Cloudflare / Quad9 解析，本地网站按国家域名后缀（美国另含 `.gov` `.mil` `.edu`）和 GeoIP 识别 |
| `direct` | `home`（默认）· `none` | `home`：所在国家的网站直连，照常可用。`none`：除局域网外全部经代理，DNS 也一样，本地网站看到的也是代理所在地区 |
| `exit` | `HK` `TW` `JP` `SG` `KR` `US` `UK` `DE` `FR` `CA` `AU`，或列表 | 前置组只用该地区的机场节点（按国旗、中英文名称或代码匹配），出口地区不会漂移 |
| `direct_rules` | mihomo 规则列表 | 额外需要直连的网站，例如用全球 CDN、GeoIP 判断不了的银行：`"DOMAIN-SUFFIX,chase.com"` |

三种情况覆盖大多数人：
- **人在国内**（默认，不写 `[region]` 的预设都是这种）：国内网站直连，其余经代理。
- **[`overseas`](profiles/zh-CN/overseas.toml)**：人在美国，想访问其他地区的内容。美国网站直连；其余走日本节点，DNS 也从日本解析。用 `--expect-exit JP --home US` 验证。
- **[`full-tunnel`](profiles/zh-CN/full-tunnel.toml)**：人在国内，但所有网站（包括国内网站）都应看到代理所在的地区，而不是中国。用 `--expect-exit US` 验证。

**kill switch 开着时，直连网站照常可用。** 这些连接由代理内核自己发出，kill switch 会放行内核，同时继续拦截其他所有程序：Linux 靠生成配置里的 `routing-mark` 识别，macOS 靠内核以 root 运行，Windows 靠内核在客户端的服务模式下以 SYSTEM 运行。`doctor` 会检查这一点。GeoIP 对不在全球 CDN 上的网站最准；其他网站可用 `direct_rules` 补充。

固定地区解决的是 IP 和 DNS 层面；时区、语言、账号历史是另外的信号，Airtight 不会改动。

## 选择你的代理结构

<p align="center"><img src="docs/images/zh/topologies.svg#gh-light-mode-only" alt="五种代理结构与各自的出口" width="100%"><img src="docs/images/zh/topologies-dark.svg#gh-dark-mode-only" alt="五种代理结构与各自的出口" width="100%"></p>
<p align="center"><sub><b>代理结构。</b>每行一个预设。深色框＝你的设备；青色边框＝网站看到的那一跳；右侧标签是最终出口（青色＝固定，琥珀色＝可能变化）；虚线箭头＝留在机场节点的流量。</sub></p>

| 预设 | 链路 | 适合 | 出口 |
|---|---|---|---|
| [`direct`](profiles/zh-CN/direct.toml) | 机场 → 目标 | 只有机场订阅 | 机场节点（敏感服务手动固定） |
| [`chain`](profiles/zh-CN/chain.toml) | 机场 → 落地 → 目标 | 机场 + 住宅 IP / 自建 VPS，AI 与账号风控 | **落地 IP，前置怎么切换都不变** |
| [`relay`](profiles/zh-CN/relay.toml) | 自建中转 → 落地 → 目标 | 不用机场，全自建 | 落地 IP |
| [`multi-landing`](profiles/zh-CN/multi-landing.toml) | 机场 → 按服务分配落地 | AI、支付、社交各用不同国家的固定 IP | 每个服务各自的落地 |
| [`double-chain`](profiles/zh-CN/double-chain.toml) | 机场 → 中间跳 → 住宅落地 | 不希望住宅 IP 服务商看到机场 IP | 住宅 IP |
| [`overseas`](profiles/zh-CN/overseas.toml) | 机场（仅日本节点）→ 目标 | 人在海外，想访问其他地区的内容 | 所有网站都看到日本机场 IP |
| [`full-tunnel`](profiles/zh-CN/full-tunnel.toml) | 机场（仅美国节点）→ 目标，国内网站也一样 | 人在国内，但不想让任何网站看到国内 IP | 所有网站都看到美国机场 IP |

每个预设都生成三种格式，按客户端选用：

| 客户端 | 格式 | 目录 |
|---|---|---|
| Clash Verge Rev / Clash Party / FlClash（导入） | mihomo YAML | [`config/zh-CN/topologies/`](config/zh-CN/topologies/) |
| **FlClash** / Verge（覆写脚本，订阅照常更新） | mihomo JS | [`config/zh-CN/scripts/`](config/zh-CN/scripts/) |
| **Shadowrocket**（iPhone / iPad / Mac） | `.conf` | [`config/zh-CN/shadowrocket/`](config/zh-CN/shadowrocket/) |

sing-box（1.12 及以上）不能自己从机场订阅里取节点，所以没有预设文件：生成器从机场的 Clash（或 sing-box）订阅里读出节点写进配置（`--nodes-from` 可以是文件或链接；网页生成器和应用里粘贴订阅内容或打开文件即可）。

以上是中文组名（如「🛫 前置节点」「🤖 AI 服务」）的版本；英文组名的同款预设在 [`config/`](config/) 下，由 [`profiles/`](profiles/) 生成。

替换其中的 `CHANGE_ME` 和示例 IP 即可使用；或者复制一份 profile 修改后生成：

```bash
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml -o my.yaml                     # mihomo YAML
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml -t mihomo-js -o my.js          # FlClash / Verge 覆写脚本
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml -t shadowrocket -o my.conf     # Shadowrocket
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml -t sing-box --nodes-from 订阅 -o my.json   # sing-box（Linux 上加 --linux）
python3 tools/airtight_gen.py --list-services                                    # 查看可分流的服务
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml --lang en -o my.yaml           # 输出英文组名与注释
```

客户端能力不同，生成器只写入目标客户端真正支持的设置，并在终端里提示缺了哪些防护、哪些步骤需要在 App 内手动完成（例如 Shadowrocket 的代理链）。

profile 的写法：

```toml
lang = "zh"                 # zh 或 en：输出文件中组名与注释的语言（不写时为 en）

[region]                    # 可选，见「你在哪里，决定配置怎么写」
home = "CN"                 # 你所在的国家（默认 CN），该国网站直连
direct = "home"             # home = 所在国家的网站直连 / none = 除局域网外全部经代理
exit = "JP"                 # 前置组只用某个地区的节点（也可写列表，如 ["JP", "SG"]）
direct_rules = ["DOMAIN-SUFFIX,example.cn"]   # 额外需要直连的网站

[front]                     # 第一跳
source = "airport"          # airport = 订阅里的全部节点；nodes = 只用 [[front.nodes]]
strategy = "url-test"       # url-test / select / fallback
# subscription = "https://…"  # 仅完整 YAML 需要：由配置自己下载订阅（覆写脚本沿用客户端里的订阅）

[[landing]]                 # 落地（可多个）。除 name / via 外的字段原样写入 mihomo
name = "🏠 落地-US"
type = "socks5"
server = "203.0.113.50"     # 写 IP，不要写域名
port = 1080
udp = false                 # 是否转发 UDP，决定是否封锁该服务的 UDP
via = "front"               # front / fixed / 另一个节点名（多层链）/ none（作为第一跳直连）

[services]                  # 服务 → 出口：front / fixed / 落地名 / [同地区落地列表]
ai = "🏠 落地-US"
default = "front"

[custom_services.bank]      # 自定义服务
name = "🏦 海外银行"
rules = ["DOMAIN-SUFFIX,wise.com"]
via = "🏠 落地-US"

[check]
probe_via = "ai"            # 检测脚本的出口探针走该服务组，验证的就是落地链路
```

### 链式代理的额外防护

<p align="center"><img src="docs/images/zh/udp-trap.svg#gh-light-mode-only" alt="链式代理中 UDP 绕开落地的问题" width="100%"><img src="docs/images/zh/udp-trap-dark.svg#gh-dark-mode-only" alt="链式代理中 UDP 绕开落地的问题" width="100%"></p>
<p align="center"><sub><b>UDP 陷阱。</b>左：socks5、http 落地常常不支持 UDP，于是 QUIC、WebRTC、通话从机场节点直接出去，网站会看到两个 IP。右：Airtight 拒绝该服务的 UDP，网站只会看到落地 IP。绿色＝经过落地的 TCP；红色虚线＝UDP。<br><b>图例：</b>绿色＝受保护的路径或被放行的流量 · 红色＝泄漏或被拦截的流量 · 灰色虚线＝已经停止的组件。</sub></p>

| 风险 | Airtight 的处理 |
|---|---|
| 落地挂了回落到前置，出口 IP 突变 | 服务组只包含落地，**宁断勿漂**；多个落地仅作同地区备份 |
| UDP 没走落地（socks5 / http 落地常见），QUIC、WebRTC 从前置出网 | 落地未声明 `udp = true` 时，自动封锁该服务的 UDP；检测脚本用 STUN 比对 UDP 与 TCP 出口 |
| 落地写域名，经本地 DNS 解析暴露连接意图 | 生成器与 kill switch 都会警告；`--strict` 直接拒绝 |
| 本机直连落地 IP，暴露真实 IP 给落地服务商 | kill switch 识别 `dialer-proxy`，**只放行第一跳**，落地 IP 不进白名单 |

## 按系统 / 场景选择方案

| | 文档 | 内容 |
|---|---|---|
| 📱 | [iPhone / iPad（Shadowrocket）](docs/zh-CN/ios.md) | 导入 `.conf`、在 App 内设置代理链、iOS 的能力边界与替代保障 |
| 🦋 | [FlClash](docs/zh-CN/flclash.md) | 覆写脚本接入（Windows / Android）、DNS 覆写项保持为空、Android 系统级 kill switch |
| 🖥️ | [桌面应用](docs/zh-CN/app.md) | Windows / macOS / Linux：生成、体检、检测集成在一个窗口，可离线使用；一键导入 FlClash、Clash Verge Rev、Clash Party，扫码发送到 iPhone；保护页可开关 kill switch、实测泄漏，自检发现漏出时弹系统通知，可开机自启常驻托盘，并通过签名的应用内更新升级；Windows 上还会列出以系统身份运行的第三方后台程序（代理停掉时它们仍能直连），勾选即可拦截；系统为深色时应用和网页也随之变深（取决于浏览器或网页视图是否报告；Linux 需较新、支持桌面门户的 WebKitGTK） |
| 🩺 | [配置体检](https://areswei.github.io/airtight/audit/?lang=zh) | 任何 mihomo / Clash 或 Shadowrocket 配置（机场给的、自己写的都行）：54 项检查，逐项列出泄漏风险和修法，可一键修复 |
| 🔍 | [网页检测页](https://areswei.github.io/airtight/check/?lang=zh) | 手机电脑通用：出口一致性、落地出口、WebRTC UDP 出口、WebRTC 本机地址、IPv6、DNS 解析器（与出口所在地交叉核对）、时区与语言是否与出口一致 |
| 🪟 | [Windows](docs/zh-CN/windows.md) | Clash Verge Rev / Clash Party / FlClash / v2rayN 设置；智能多宿主解析、Teredo、WSL2、Hyper-V |
| 🍎 | [macOS](docs/zh-CN/macos.md) | 系统 DNS 与 TUN 劫持、iCloud 专用代理、pf 锚点、LaunchDaemon |
| 🐧 | [Linux](docs/zh-CN/linux.md) | 桌面客户端与裸 mihomo + systemd；Docker/虚拟机 FORWARD 链、systemd-resolved、SSH 安全 |
| 🧭 | [场景方案](docs/zh-CN/scenarios.md) | 日常、AI/账号运营、多账号、开发者、无头服务器、公共 Wi-Fi、游戏、公司内网 |


三端 kill switch 提供相同的子命令：

| 子命令 | 作用 |
|---|---|
| `detect` | 识别正在运行的客户端内核、配置文件、TUN 网卡（Clash Verge Rev / Clash Party / FlClash / 裸 mihomo） |
| `doctor` | 检查本系统特有的泄漏隐患，并给出修复建议 |
| `up --config auto` | 从运行中的内核读取配置，只放行第一跳节点 |
| `nodes` | 预览将被放行的地址 |
| `boot-dns` | 预览将被放行的引导 DNS（从配置的 `default-nameserver` 与 `proxy-server-nameserver` 读取） |
| `pause 120` | 临时放行（Wi-Fi 认证页），到时或 Ctrl-C 自动恢复 |
| `refresh` / `status` / `down` | 节点变更后重新加载 / 查看状态 / 关闭 |
| `install` | 开机兜底（Linux systemd、macOS LaunchDaemon；Windows 防火墙规则本身就会持久保存） |
| `selftest` | 开启后绕开 TUN、直接从网卡往外连，数一数漏出去几次；不改任何东西 |
| `guard-install` | 安装一个系统服务，每 5 秒检查一次规则，被删或被改就恢复成你上次开启的那套；换网络或唤醒后还会自己跑一遍 `selftest`。它不会自行开启防护 |
| `helper-install --user 用户名` | 默认关闭。允许这一个用户免密码开关防护、暂停、刷新和查看状态（桌面应用会用它） |
| `trust` / `untrust` / `networks` | 把当前网络标为可信（按路由器的 MAC 地址）、取消、列出；配合 `--trusted-lan` 使用 |
| `policy set KEY VALUE --apply` | 每次 `up` 都会加上的选项（`trusted-lan`、`allow-vpn`，Linux / macOS 还有 `any-tun`、`tun`，Windows 还有 `block-services`），存在只有 root 能改的文件里；应用的「网络与其他 VPN」卡片设置的就是它 |

<p align="center"><img src="docs/images/zh/killswitch-commands.svg#gh-light-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"><img src="docs/images/zh/killswitch-commands-dark.svg#gh-dark-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"></p>
<p align="center"><sub><b>kill switch 命令。</b>上排按从左到右的顺序执行一次；下排是日常会用到的命令。粗体为 Linux / macOS 命令，灰色为 Windows 对应写法。Windows 防火墙规则重启后自动保留，因此没有 install 这一步。</sub></p>

`up` 的选项：`--allow-vpn HOST` 只放行另一个 VPN 连它自己的服务器；`--trusted-lan` 只在用 `trust` 标记过的网络上开放局域网；Linux 和 macOS 上只放行配置里开启的那张 TUN 网卡，`--any-tun` 放行任意 TUN 网卡。Windows 上对应的新命令是 `Selftest`、`InstallGuard`、`InstallHelper -User 用户名`、`Trust` / `Untrust` / `Networks` 和 `Policy -Key K -Value V -Apply`，选项是 `-AllowVpn`、`-TrustedLan` 和 `-BlockServices 服务名`（见 [Windows 上的后台服务](docs/zh-CN/windows.md)）。

<p align="center"><img src="docs/images/zh/guard.png#gh-light-mode-only" alt="守护的工作方式：规则被删或被放宽，5 秒内恢复；换网络或唤醒后自动实测，有漏出就弹通知" width="100%"><img src="docs/images/zh/guard-dark.png#gh-dark-mode-only" alt="守护的工作方式：规则被删或被放宽，5 秒内恢复；换网络或唤醒后自动实测，有漏出就弹通知" width="100%"></p>
<p align="center"><sub><b>守护做什么</b>：执行 <code>guard-install</code>（Windows 上是 <code>InstallGuard</code>）之后。上：恢复规则。下：自动实测和它的两种结果。</sub></p>

## 快速开始

### 1. 应用防泄漏配置

已经有配置了？用[配置体检](https://areswei.github.io/airtight/audit/?lang=zh)检查它：机场给的、自己写的 mihomo / Clash YAML 或 Shadowrocket `.conf` 都行，逐项列出泄漏风险和修法。在浏览器里完成，电脑上也可以运行 `python3 check/airtight_audit.py config.yaml`。加 `--fix fixed.yaml`（或点页面上的修复按钮）会得到一份改好的副本，所有不需要猜测的修法都已应用。

最省事的方式：用[网页配置生成器](https://areswei.github.io/airtight/generate/?lang=zh)回答四个问题（你在哪里、希望网站看到哪个国家、有没有落地、用哪个 App），直接在浏览器里生成 Shadowrocket、FlClash、Clash Verge Rev、Clash Party 或 mihomo 的配置。订阅链接和落地密码都留在你的设备上。

也可以手动选择：按上文选好拓扑，把对应的 YAML 作为 Clash Verge Rev 的「全局扩展配置」，或作为 Clash Party / FlClash 的覆写导入。**必须开启 TUN 模式**，并关闭客户端自带的「DNS 覆写」（或保持与 Airtight 一致），详见各系统文档。

### 2. 启用 kill switch

**Linux / macOS**
```bash
sudo ./killswitch/linux/airtight.sh detect          # macOS 把 linux 换成 macos
sudo ./killswitch/linux/airtight.sh doctor
sudo ./killswitch/linux/airtight.sh up --config auto
sudo ./killswitch/linux/airtight.sh install         # 开机兜底
```

**Windows**（管理员 PowerShell）
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\killswitch\windows\airtight.ps1 Detect
.\killswitch\windows\airtight.ps1 Doctor
.\killswitch\windows\airtight.ps1 Up -Config auto
```

也可以手动指定配置文件（`--config FILE`，可重复），或用 `--nodes nodes.txt` 直接提供节点列表。链式代理会被自动识别：只放行第一跳，落地不允许直连。

<p align="center"><img src="docs/images/zh/killswitch-rules.svg#gh-light-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"><img src="docs/images/zh/killswitch-rules-dark.svg#gh-dark-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"></p>
<p align="center"><sub><b>kill switch 放行与拦截。</b>每行是一类出站流量；绿色 ✓＝放行，红色 ✗＝拦截。三列分别是各系统上实现这一行的规则或集合，名称与 <code>status</code> 输出及防火墙界面里看到的一致。</sub></p>

除了物理网卡出站白名单，kill switch 还会：
- **封锁发往局域网的 DNS（53/853）**：防止系统绕开 TUN 直接问路由器。内网 DNS 必需时可加 `--allow-lan-dns`。
- **接管 Linux 的 FORWARD 链**：Docker、虚拟机、热点共享的流量同样受保护。

### 3. 检测

手机上用浏览器打开[网页检测页](https://areswei.github.io/airtight/check/?lang=zh)（检测页就是仓库里的单个文件 [`docs/check/index.html`](docs/check/index.html)，通过 GitHub Pages 发布，也可以下载后在本地打开）；电脑上也可以运行脚本：

<p align="center"><img src="docs/images/zh/checker-result.png#gh-light-mode-only" alt="两部手机上的泄漏检测页：一次密封，7 项全部通过；一次有泄漏，DNS 解析器位于用户所在的国家（模拟数据）" width="100%"><img src="docs/images/zh/checker-result-dark.png#gh-dark-mode-only" alt="两部手机上的泄漏检测页：一次密封，7 项全部通过；一次有泄漏，DNS 解析器位于用户所在的国家（模拟数据）" width="100%"></p>
<p align="center"><sub><b>手机上的泄漏检测页</b>：真实页面跑完两遍的结果，一次密封，一次有两处泄漏，旁边各是一行查到的证据。网络请求用文档专用地址模拟。圆环与状态颜色：青色＝通过，红色＝发现泄漏，琥珀色＝无法判断（例如网络不通），灰色＝跳过。</sub></p>

```bash
python3 check/airtight_check.py
python3 check/airtight_check.py --expect-exit 203.0.113.50            # 链式：出口必须是落地 IP
sudo python3 check/airtight_check.py --kill-cmd "pkill -9 mihomo"     # 测试进程被杀
python3 check/airtight_check.py --expect-exit US --home CN            # 固定出口地区：所有出口都在美国；你在国内
```

```
[PASS] exit    12/12 次请求，出口唯一：203.0.113.50（= 预期落地）
[PASS] udp     UDP 无出口（被封锁或不可用）——不会从别处泄漏
[PASS] ipv6    无 IPv6 出口
[PASS] dns     解析器：198.51.100.53 US AS13335 Cloudflare [Mullvad, bash.ws]
[PASS] dot     DoT(853) 已被阻断
[PASS] kill    代理进程被杀后所有出站均失败（kill switch 生效）
[SKIP] webrtc  需浏览器检测：https://browserleaks.com/webrtc

结论：密封。所有已运行的检测都通过。
```

结论只有三种：**密封**（所有检测都运行并通过）、**有泄漏**（至少一项发现泄漏）、**证据不足**（没发现泄漏，但有检测没能完成，因此不算通过）。退出码分别是 0、1、3。

## 如何验证

<p align="center"><img src="docs/images/zh/tested.png#gh-light-mode-only" alt="CI 每次推送都测什么：3 个系统实战演练、每次连续杀内核 20 次、恢复时间中位数不超过 2 秒、2 种已公开攻击、54 项体检、2 万份模糊测试配置" width="100%"><img src="docs/images/zh/tested-dark.png#gh-dark-mode-only" alt="CI 每次推送都测什么：3 个系统实战演练、每次连续杀内核 20 次、恢复时间中位数不超过 2 秒、2 种已公开攻击、54 项体检、2 万份模糊测试配置" width="100%"></p>
<p align="center"><sub><b>下面这些检查背后的数字。</b></sub></p>

每次推送都会在 GitHub 的真实运行环境里跑这些检查（[`ci.yml`](.github/workflows/ci.yml)）：

| 检查 | 证明了什么 |
|---|---|
| **Linux 端到端**（[`tests/e2e_linux.sh`](tests/e2e_linux.sh)） | 在两个网络命名空间里运行真实的 mihomo 内核、TUN 和 nftables，并放置会记录每个来访者的「运营商 DNS」、DoT 服务器和 STUN 服务器。先证明泄漏途径确实存在，且没有 kill switch 时杀掉内核会泄漏；再开启 kill switch 验证：网站经中转访问，域名在远端解析；运营商 DNS 收不到你的任何查询，直接发给它的也不行；DoT 连不到任何地方；STUN（WebRTC 用的就是它）看到的是中转而不是你；不支持 UDP 的落地，其 UDP 被拒绝而不是绕路发出；直连网站能打开；绑定物理网卡的程序被拦截；任何程序（包括内核）都无法直连落地。内核被杀后，TCP、UDP、DNS 和直连网站全部断开 |
| **Windows 和 macOS 的 kill switch 实战演练**（[`tests/e2e_windows.ps1`](tests/e2e_windows.ps1)、[`tests/e2e_macos.sh`](tests/e2e_macos.sh)） | 真实 mihomo 内核以 SYSTEM / root 运行，挡在真实的 Windows 防火墙或 pf 后面。程序无法从网卡直接出去（TCP、UDP DNS、STUN、DoT）；连续杀内核 20 次，内核停着时什么都出不去；Refresh 反复重建规则时发起数千次连接；TunnelVision 的 /32 恶意路由（CVE-2024-3661）和 TunnelCrack LocalNet 的伪装子网都打不开出口；规则被删或被放宽后守护会恢复；助手只能运行允许的命令；`--allow-vpn` 和可信网络只放开该放开的；故意打开一条出口时，`selftest` 和守护的自动实测都会报出来。Linux 演练也跑同样的混沌测试，每次演练都给出泄漏概率上界 |
| 脚本 | `airtight.ps1` 能被 Windows PowerShell 5.1 解析并通过单元测试；生成的 pf 规则能被 `pfctl` 加载；macOS 脚本能在 bash 3.2 上运行 |
| 桌面应用 | 保护页和网页在 Chromium 和 WebKit 中以亮色、深色两种主题检查（对比度、二维码），并在 Linux（WebKitGTK）和 Windows（WebView2）的真实应用窗口里检查，包括漏出通知和开机自启；Windows 上没有管理员权限时，脚本除只读的 `Services` 外一律拒绝，应用的提权操作从受保护的副本运行；更新用的 `latest.json` 和签名也会检查 |
| 配置 | 每个预设都能被 mihomo 和 Concord（FlClash 0.9.6 起）加载；覆写脚本与 YAML 得到相同的配置；`config/` 里的文件与生成器输出一致 |
| 网页生成器 | 与命令行生成的文件完全一致，并在 Pyodide（浏览器里的 Python）中实际运行 |
| 配置体检 | 每种格式 5000 份埋了泄漏的配置全部查出，2500 份安全配置和 Airtight 自己的预设零误报；每次 20000 份随机和损坏的配置都不会让体检或修复崩溃；同样在 Pyodide 中运行 |

此外，[验收流程](.github/workflows/accept.yml)会在 GitHub 托管的 macOS 和 Windows 上安装真实的 `.dmg` 和 `setup.exe`，逐项跑发布验收清单；[每晚的长时间运行](.github/workflows/nightly.yml)会杀内核 200 次。

## 须知

- **会断网是设计如此**：kill switch 启用后，代理没运行就上不了网。需要临时直连请执行 `down`。
- **直连网站要求内核可被识别**：macOS 上内核以 root 运行、Windows 上内核在服务模式下以 SYSTEM 运行、Linux 上配置设置了 `routing-mark`（生成的配置已包含）时，kill switch 会放行代理内核自己的连接，所在国家的网站照常可用。做不到时 `doctor` 会提示。加 `--no-core-direct` / `-NoCoreDirect` 可连这些也一并拦截。Windows 上放行 SYSTEM 也就放行了所有以 LocalSystem 运行的服务：`Doctor` 会列出其中的第三方服务，`-BlockServices 服务名` 拦截你指定的那些。
- **节点地址会变**：机场换 IP 后若代理连不上，执行 `refresh`。
- **局域网默认放行**（打印机、NAS、投屏），但发往局域网的 DNS 默认封锁。追求极致可加 `--no-lan` / `-NoLan`，或用 `--trusted-lan` / `-TrustedLan` 只在用 `trust` 标记过的网络上开放局域网。
- **其他 VPN 也会被拦**：kill switch 开启时，公司 VPN 等连不上自己的服务器。用 `--allow-vpn HOST` / `-AllowVpn HOST` 放行它；落地节点不会因此被放行。
- **`down` 不会卸载守护和助手**：守护不会自行开启防护。用 `guard-uninstall` / `helper-uninstall`（`UninstallGuard` / `UninstallHelper`）卸载它们。
- **应用内更新有签名**：桌面应用只安装签名与应用内置公钥一致的新版本。
- **应用不会以管理员身份运行别人能改的脚本**：先校验 kill switch 脚本的哈希，再从只有管理员（macOS、Linux 上是 root）能写的文件夹运行这份副本。
- **系统 DNS 不要指向路由器**：这类查询不进 TUN，会被封锁导致解析失败。`doctor` 会检测到并给出修改方法。
- **WebRTC 本机地址**由网页直接读取，任何代理都挡不住。检测页如果显示公网地址，请关闭网卡的 IPv6，或在浏览器里限制 WebRTC（Firefox：`media.peerconnection.ice.default_address_only`；Chrome：WebRTC Network Limiter 扩展；也可用 uBlock Origin 的「防止 WebRTC 泄露本地 IP」）。
- **DNS「注意」**：没有解析器位于你所在的国家，但有的不在出口所在地。按解析器判断访客位置的网站会看到那个国家，解析器的运营方也能看到你查询的域名。可能的原因之一：机场的国内中转节点替你解析了域名。
- **提示信息的语言**：kill switch、检测脚本和生成器默认输出英文；系统语言为中文，或设置 `AIRTIGHT_LANG=zh` 时输出中文（sudo 下写成 `sudo AIRTIGHT_LANG=zh ./airtight.sh …`；PowerShell 中先执行 `$env:AIRTIGHT_LANG='zh'`）。生成的配置文件不受影响。
- **这不是匿名工具**。Airtight 解决的是技术性泄漏；时区、语言、浏览器指纹、账号关联不在范围内。
- 本项目仅用于网络技术研究与个人隐私保护，请遵守所在地法律法规。

## 路线图

- [x] 拓扑生成器：直连 / 链式 / 中转 / 多落地 / 多层链
- [x] 生成器输出 mihomo JS（FlClash）与 Shadowrocket
- [x] 网页检测页（iPhone 可用）
- [x] 生成器输出 sing-box，kill switch 也能读取 sing-box 配置
- [ ] 生成器输出 Stash
- [x] CI 中启动 mihomo 内核做端到端泄漏回归
- [x] 网页配置生成器
- [x] 任意 mihomo / Clash 与 Shadowrocket 配置的体检
- [x] 桌面应用与一键导入
- [x] 能自己恢复的 kill switch（守护），带泄漏自检和漏出通知
- [x] CI 中 Windows 和 macOS 的 kill switch 实战演练
- [x] 签名的应用内更新
- [ ] 节点名识别正则 + 真实样本测试集
- [x] 分系统方案与 detect / doctor / pause
- [ ] OpenWrt 网关模式

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。发现泄漏请按 [SECURITY.md](SECURITY.md) 私下报告。

## License

[MIT](LICENSE)
