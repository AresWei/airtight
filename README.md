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
config/mihomo-airtight.yaml     防泄漏覆写（DNS / TUN / 嗅探 / 代理组 / 规则）
killswitch/linux/airtight.sh    nftables，支持 systemd 开机兜底
killswitch/macos/airtight.sh    pf 锚点，不改 /etc/pf.conf，支持 LaunchDaemon
killswitch/windows/airtight.ps1 Windows Defender 防火墙，规则持久化
check/airtight_check.py         泄漏检测（仅标准库，三端通用）
```

## 快速开始

### 1. 应用防泄漏配置

把 [`config/mihomo-airtight.yaml`](config/mihomo-airtight.yaml) 作为 Clash Verge Rev 的「全局扩展配置」，或作为 Mihomo Party / FlClash 的覆写导入。**必须开启 TUN 模式。**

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

### 3. 检测

```bash
python3 check/airtight_check.py
sudo python3 check/airtight_check.py --kill-cmd "pkill -9 mihomo"     # 测试进程被杀
```

```
[PASS] exit    12/12 次请求，出口唯一：203.0.113.8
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

- [ ] 单一源配置编译到 Mihomo JS / sing-box / Shadowrocket
- [ ] CI 中启动 mihomo 内核做端到端泄漏回归
- [ ] 节点名识别正则 + 真实样本测试集
- [ ] OpenWrt 网关模式

## License

[MIT](LICENSE)
