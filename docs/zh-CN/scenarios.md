# 场景方案

[English](../scenarios.md) | **简体中文**

先找到自己的场景，再看对应系统的文档：[Windows](windows.md) · [macOS](macos.md) · [Linux](linux.md)。

## 速查表

<p align="center"><img src="../images/zh/topologies.svg#gh-light-mode-only" alt="五种代理结构" width="100%"><img src="../images/zh/topologies-dark.svg#gh-dark-mode-only" alt="五种代理结构" width="100%"></p>
<p align="center"><sub><b>代理结构。</b>每行一个预设。深色框＝你的设备；青色边框＝网站看到的那一跳；右侧标签是最终出口（青色＝固定，琥珀色＝可能变化）；虚线箭头＝留在机场节点的流量。</sub></p>

| 场景 | 拓扑 | kill switch 参数 | 检测命令 | 关键注意点 |
|---|---|---|---|---|
| 人在海外，想看其他地区的内容 | `overseas` | `up --config auto` | `--expect-exit JP --home US` | 用 `exit` 固定地区；DNS 也从该地区解析 |
| 人在国内，但不想让网站看到国内 IP | `full-tunnel` | `up --config auto` | `--expect-exit US` | 国内网站经代理会变慢；时区、语言是另外的信号 |
| 日常上网 | `direct` | `up --config auto` | `airtight_check.py` | 敏感服务固定节点，其余流量自动选择 |
| AI / 电商 / 账号运营 | `chain` | `up --config auto` | `--expect-exit <落地IP>` | 出口必须恒定；检查 UDP 是否也走落地 |
| 多账号矩阵 | `multi-landing` | `up --config auto` | 逐个服务改 `probe_via` 验证 | 每个服务对应一个落地，不要混用 |
| 不想让住宅 IP 商看到机场 | `double-chain` | `up --config auto` | `--expect-exit <住宅IP>` | 中间跳必须支持 UDP 或 UDP-over-TCP |
| 全自建，不用机场 | `relay` | `up --config auto` | `--expect-exit <落地IP>` | 中转节点会被放行，落地不放行 |
| 开发者（Docker / WSL / 虚拟机） | 任意 | Linux 保持默认（接管 FORWARD 链）；Windows 用 WSL mirrored 模式 | `doctor` | 容器、虚拟机是最常被遗漏的出口 |
| 无头服务器 / 家庭服务器 | `chain` 或 `relay` | `up` + `install` | `--kill-cmd "systemctl kill -s KILL mihomo"` | mihomo 用 systemd 守护；远程机器先用 `pause` 演练 |
| 出差 / 公共 Wi-Fi | 任意 | 保持启用 | — | 遇到认证页用 `pause 120`，到时自动恢复 |
| 游戏 / 语音通话 | `chain`（落地需支持 UDP）或 `direct` | 默认 | `--only udp` | 落地不支持 UDP 时，游戏应走前置或直连，不要放进落地组 |
| 公司网络 / 访问内网资源 | 任意，另加自定义 DIRECT 规则 | `--allow-lan-dns`（内网 DNS 必需时） | `doctor` | 放行局域网 DNS 等于接受内网 DNS 能看到你的查询 |

## 场景详解

### 地区：人在海外，或人在国内但不想被识别为国内

<p align="center"><img src="../images/zh/regions.svg#gh-light-mode-only" alt="三种地区设置：默认国内分流、国内全局出境、海外用户日本出口" width="100%"><img src="../images/zh/regions-dark.svg#gh-dark-mode-only" alt="三种地区设置：默认国内分流、国内全局出境、海外用户日本出口" width="100%"></p>
<p align="center"><sub><b>你在哪里，网站看到的是哪里。</b>每行是一种 <code>[region]</code> 设置。深色框＝你和你所在的地方；青色边框＝代理节点及其地区；右侧标签是网站看到的地区；灰色小字是对应的设置。<br><b>图例：</b>青色实线＝经代理 · 琥珀色虚线＝直连，由代理内核自己发出，kill switch 会放行。</sub></p>

- **人在美国，访问其他地区的内容**（`overseas`）：`home = "US"` 让美国网站直连（按 `.us` `.gov` `.mil` `.edu` 与美国 GeoIP 识别），并用 Cloudflare / Quad9 解析节点域名，不用国内 DNS；`exit = "JP"` 让前置组只用日本节点。其他网站看到的是日本 IP，其 DNS 也经代理发出，CDN 会按日本返回结果。`UK`、`CA`、`AU` 等其他列出的国家同理。
- **人在国内，所有网站都看到代理所在地区**（`full-tunnel`）：`direct = "none"` 让国内网站及其 DNS 也经代理，国内网站看到的是出口地区而不是中国。国内网站会变慢。
- 用 `--expect-exit JP`（脚本）验证地区，或在网页检测页的「预期出口」里填 `JP`。`--home` 填你真实所在的地方，DNS 检测才知道哪个国家算泄漏。
- 固定地区解决的是 IP 和 DNS。时区、浏览器语言、所登录账号的历史是另外的信号。

### AI / 电商 / 账号运营：出口恒定是第一要务
- 用 `chain` 预设，在 `[services]` 里把 `ai`、`payment` 等服务指向落地，并设置 `[check] probe_via = "ai"`。
- 验证时执行 `python3 check/airtight_check.py --expect-exit <落地IP>`，或在手机上打开[网页检测页](https://areswei.github.io/airtight/check/?lang=zh)，确保 `exit` 和 `udp` 两项都通过。
- 落地最好用**同地区**的备份：`ai = ["🏠 落地-US-1", "🏠 落地-US-2"]`。跨地区备份会在切换时触发风控。
- 浏览器时区和语言与落地地区保持一致，这属于风控层面的一致性，Airtight 不处理。

<p align="center"><img src="../images/zh/udp-trap.svg#gh-light-mode-only" alt="链式代理里的 UDP 陷阱" width="100%"><img src="../images/zh/udp-trap-dark.svg#gh-dark-mode-only" alt="链式代理里的 UDP 陷阱" width="100%"></p>
<p align="center"><sub><b>UDP 陷阱。</b>左：socks5、http 落地常常不支持 UDP，于是 QUIC、WebRTC、通话从机场节点直接出去，网站会看到两个 IP。右：Airtight 拒绝该服务的 UDP，网站只会看到落地 IP。绿色＝经过落地的 TCP；红色虚线＝UDP。<br><b>图例：</b>绿色＝受保护的路径或被放行的流量 · 红色＝泄漏或被拦截的流量 · 灰色虚线＝已经停止的组件。</sub></p>

### 开发者：容器与虚拟机是盲区
- **Linux**：kill switch 默认接管 FORWARD 链，Docker、Podman、libvirt 的流量都受保护；不要加 `--no-forward`。
- **Windows**：WSL2 默认的 NAT 模式可能绕过主机防火墙。在 `.wslconfig` 中设置 `networkingMode=mirrored`。
- **macOS**：Docker Desktop 和 OrbStack 的流量最终从宿主出网，pf 的 out 规则可以覆盖。
- Git 走 SSH（22 端口）时同样经过 TUN。如果需要直连公司内网 Git，请在自定义规则中写 DIRECT。

### 无头服务器：可靠性和防护同样重要
- 用裸 mihomo 加 systemd（`Restart=always`），见 [Linux 文档](linux.md#裸-mihomo--systemd服务器推荐)。
- 执行 `install` 后，kill switch 会在网络启动之前生效，重启后也没有空窗期。
- 入站 SSH 不受影响。首次在远程机器上启用前，建议先执行一次 `pause 60`，确认能自动恢复，再执行 `up`。

### 公共 Wi-Fi：认证页与"宁断勿漏"的冲突
- 认证页需要直连，而 kill switch 会拦住它。执行 `pause 120`，在 2 分钟内完成认证，时间到或按 Ctrl-C 都会自动恢复防护。
- 认证期间不要打开其他网站。

### 游戏 / 语音：UDP 的取舍
- 住宅 socks5 落地通常不转发 UDP，Airtight 会封锁走该落地服务的 UDP，游戏和语音会因此无法连接。
- 有两种解决办法：一是让游戏走前置或直连（不要把游戏放进落地组）；二是换成支持 UDP 的落地（自建 VPS，例如 ss 加 `udp-over-tcp`，或 vless 的 xudp），并声明 `udp = true`。
