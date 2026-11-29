# macOS 方案

[English](../macos.md) | **简体中文**

> 适用：macOS 12 及以上（Intel / Apple Silicon）。kill switch 兼容系统自带的 bash 3.2，不需要安装任何依赖。
> 客户端菜单名称会随版本变化，下文以功能描述为准。

## 推荐组合

| 客户端 | 内核 | 使用 Airtight 配置 | kill switch | 说明 |
|---|---|---|---|---|
| **Clash Verge Rev**（推荐） | mihomo | 全局扩展配置（Merge） | `--config auto` | 开启 TUN 时会自动把系统 DNS 改为公网地址，正好满足劫持条件 |
| Clash Party | mihomo | 覆写（YAML），设为全局 | `--config auto` | 首次开启 TUN 需要授权 |
| FlClash | mihomo | 覆写 / 导入配置 | `--config auto` | 注意它的 DNS 覆写开关 |
| 裸 mihomo（launchd） | mihomo | 直接作为 config.yaml | `--config auto` | 进阶用户 |

## 三步上手

<p align="center"><img src="../images/zh/how-it-works.svg" alt="工作原理" width="100%"></p>

```bash
# 1. 在客户端中导入 config/topologies/ 下你选的拓扑，开启 TUN，然后：
sudo ./killswitch/macos/airtight.sh detect     # 确认识别到内核、配置文件
sudo ./killswitch/macos/airtight.sh doctor     # 先看系统层面有哪些隐患

# 2. 启用 kill switch，并安装开机兜底
sudo ./killswitch/macos/airtight.sh up --config auto
sudo ./killswitch/macos/airtight.sh install

# 3. 检测
python3 check/airtight_check.py --kill-cmd "sudo pkill -9 -f verge-mihomo"
```

规则以 pf 锚点 `com.apple/250.Airtight` 加载，**不修改 `/etc/pf.conf`**，系统升级也不会把它冲掉。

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

| 场景 | 命令 |
|---|---|
| 机场更新了节点 IP | `sudo ./airtight.sh refresh` |
| 酒店 / 机场 Wi-Fi 认证页 | `sudo ./airtight.sh pause 120` |
| 暂时关闭 | `sudo ./airtight.sh down` |
| 查看状态 | `sudo ./airtight.sh status` |

## 断网后如何恢复

```bash
sudo pfctl -a com.apple/250.Airtight -F all          # 清空 Airtight 规则
sudo launchctl bootout system /Library/LaunchDaemons/dev.airtight.killswitch.plist   # 取消开机兜底
```
