# Airtight · 密不透风

> 给代理客户端加一层**系统级**防泄漏：DNS 不泄漏、出口不漂移、断连不回落、进程被杀也不裸奔。

市面上的分流规则（Clash / Mihomo / Shadowrocket 配置）都只活在客户端进程里——进程崩溃或被杀，TUN 路由随之消失，系统会**静默回到直连**。Airtight 把兜底放到操作系统防火墙，并用脚本把每一项防护变成可以实测的结果。

| 泄漏场景 | 常见根因 | Airtight 的做法 | 所在层 |
|---|---|---|---|
| DNS 泄漏 | 海外域名被国内 DNS 解析；fallback 并发查询；浏览器内置 DoH/DoT 绕过 | 海外 DoH 为默认上游并经代理发出（`respect-rules`），国内 DoH 仅白名单；不用 fallback；封 853 与常见 DoH 域名 | 配置 |
| 出口不一致 | url-test 自动漂移；本地解析与出口地域不符；IPv6 直连 | 敏感服务固定节点；fake-ip + 嗅探让远端解析；彻底关闭 IPv6 | 配置 |
| 断连回落直连 | 代理组里放了 `DIRECT` | 所有代理组都**不含** DIRECT，节点全挂 = 请求失败 | 配置 |
| 进程被杀 / 崩溃 | TUN 路由随进程消失 | 物理网卡出站白名单（nftables / pf / Windows 防火墙），只放行节点与局域网 | **系统** |
| 开机空窗 | 代理启动前的几秒已经在直连 | systemd / LaunchDaemon / 持久化防火墙规则，开机即阻断 | **系统** |

## 工作原理

```
           ┌─────────── 应用流量 ───────────┐
           ▼                                │
     ┌──────────┐   代理进程存活   ┌──────────────┐
     │   TUN    │ ───────────────▶ │ mihomo 内核  │ ──▶ 节点 IP（白名单放行）
     └──────────┘                  └──────────────┘
           ▲
           │ 进程被杀 → TUN 消失 → 流量落到物理网卡
           ▼
   ┌────────────────────────────────────────────┐
   │ Airtight：物理网卡只允许 局域网 / 节点 / 引导 DNS │ ──▶ 其余一律 DROP
   └────────────────────────────────────────────┘
```

## 目录

```
profiles/*.toml                 拓扑描述（直连 / 链式 / 中转 / 多落地 / 多层链），复制一份改成你的
tools/airtight_gen.py           拓扑生成器：profile → 完整的 mihomo 防泄漏覆写
config/topologies/*.yaml        各预设的生成结果，可直接使用
config/mihomo-airtight.yaml     默认配置（= 直连单跳）
killswitch/linux/airtight.sh    nftables，支持 systemd 开机兜底
killswitch/macos/airtight.sh    pf 锚点，不改 /etc/pf.conf，支持 LaunchDaemon
killswitch/windows/airtight.ps1 Windows Defender 防火墙，规则持久化
check/airtight_check.py         泄漏检测（仅标准库，三端通用）
```

## 选择你的代理结构

| 预设 | 链路 | 适合 | 出口 |
|---|---|---|---|
| [`direct`](profiles/direct.toml) | 机场 → 目标 | 只有机场订阅 | 机场节点（敏感服务手动固定） |
| [`chain`](profiles/chain.toml) | 机场 → 落地 → 目标 | 机场 + 住宅 IP / 自建 VPS，AI 与账号风控 | **落地 IP，前置怎么切换都不变** |
| [`relay`](profiles/relay.toml) | 自建中转 → 落地 → 目标 | 不用机场，全自建 | 落地 IP |
| [`multi-landing`](profiles/multi-landing.toml) | 机场 → 按服务分配落地 | AI、支付、社交各用不同国家的固定 IP | 每个服务各自的落地 |
| [`double-chain`](profiles/double-chain.toml) | 机场 → 中间跳 → 住宅落地 | 不希望住宅 IP 服务商看到机场 IP | 住宅 IP |

直接使用 `config/topologies/` 下对应文件，替换其中的 `CHANGE_ME` 和示例 IP；或者复制一份 profile 修改后生成：

```bash
python3 tools/airtight_gen.py profiles/chain.toml -o my-airtight.yaml
python3 tools/airtight_gen.py --list-services      # 查看可分流的服务
```

profile 的写法：

```toml
[front]                     # 第一跳
source = "airport"          # airport = 订阅里的全部节点；nodes = 只用 [[front.nodes]]
strategy = "url-test"       # url-test / select / fallback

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

| 风险 | Airtight 的处理 |
|---|---|
| 落地挂了回落到前置，出口 IP 突变 | 服务组只包含落地，**宁断勿漂**；多个落地仅作同地区备份 |
| UDP 没走落地（socks5 / http 落地常见），QUIC、WebRTC 从前置出网 | 落地未声明 `udp = true` 时，自动封锁该服务的 UDP；检测脚本用 STUN 比对 UDP 与 TCP 出口 |
| 落地写域名，经本地 DNS 解析暴露连接意图 | 生成器与 kill switch 都会警告；`--strict` 直接拒绝 |
| 本机直连落地 IP，暴露真实 IP 给落地服务商 | kill switch 识别 `dialer-proxy`，**只放行第一跳**，落地 IP 不进白名单 |

## 快速开始

### 1. 应用防泄漏配置

按上一节选好拓扑，把对应的 YAML 作为 Clash Verge Rev 的「全局扩展配置」，或作为 Mihomo Party / FlClash 的覆写导入。**必须开启 TUN 模式。**

### 2. 启用 kill switch

kill switch 需要知道节点地址才能放行代理本身，传入你的订阅配置文件即可自动提取并解析：

**Linux**
```bash
sudo ./killswitch/linux/airtight.sh up --config ~/.config/mihomo/config.yaml
sudo ./killswitch/linux/airtight.sh install     # 可选：开机即生效
```

**macOS**
```bash
sudo ./killswitch/macos/airtight.sh up --config ~/.config/mihomo/config.yaml
sudo ./killswitch/macos/airtight.sh install     # 可选：开机即生效
```

**Windows**（管理员 PowerShell）
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\killswitch\windows\airtight.ps1 Up -Config "C:\path\to\profile.yaml"
```

也可以用 `--nodes nodes.txt` / `-NodesFile` 直接提供节点列表（每行一个 IP、CIDR 或域名）。机场更换节点后执行 `refresh`；关闭执行 `down`。

使用链式代理时，把订阅文件和生成的覆写一起传入，脚本会自动区分第一跳与落地。用 `nodes` 子命令可以先预览将被放行的地址：

```bash
./killswitch/linux/airtight.sh nodes --config subscription.yaml --config my-airtight.yaml
```

### 3. 检测

```bash
python3 check/airtight_check.py
python3 check/airtight_check.py --expect-exit 203.0.113.50            # 链式：出口必须是落地 IP
sudo python3 check/airtight_check.py --kill-cmd "pkill -9 mihomo"     # 测试进程被杀
```

```
[PASS] exit    12/12 次请求，出口唯一：203.0.113.50（= 预期落地）
[PASS] udp     UDP 无出口（被封锁或不可用）——不会从别处泄漏
[PASS] ipv6    无 IPv6 出口
[PASS] dns     解析器：198.51.100.53 United States AS13335
[PASS] dot     DoT(853) 已被阻断
[PASS] kill    代理进程被杀后所有出站均失败（kill switch 生效）
[SKIP] webrtc  需浏览器检测：https://browserleaks.com/webrtc
```

## 须知

- **会断网是设计如此**：kill switch 启用后，代理没运行就上不了网。需要临时直连请执行 `down`。
- **节点地址会变**：机场换 IP 后若代理连不上，执行 `refresh`。
- **局域网默认放行**（打印机、NAS、投屏）。追求极致可加 `--no-lan` / `-NoLan`。
- **WebRTC** 需在浏览器侧限制（如 uBlock Origin 的「防止 WebRTC 泄露本地 IP」）。
- **这不是匿名工具**。Airtight 解决的是技术性泄漏；时区、语言、浏览器指纹、账号关联不在范围内。
- 本项目仅用于网络技术研究与个人隐私保护，请遵守所在地法律法规。

## 路线图

- [x] 拓扑生成器：直连 / 链式 / 中转 / 多落地 / 多层链
- [ ] 生成器输出 sing-box / Mihomo JS / Shadowrocket
- [ ] CI 中启动 mihomo 内核做端到端泄漏回归
- [ ] 节点名识别正则 + 真实样本测试集
- [ ] OpenWrt 网关模式

## License

[MIT](LICENSE)
