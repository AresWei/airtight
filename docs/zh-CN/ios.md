# iPhone / iPad 方案（Shadowrocket）

[English](../ios.md) | **简体中文**

> 也适用于 Apple Silicon Mac 上的 Shadowrocket。

先说清楚 iOS 的边界：**iOS 不允许第三方应用设置防火墙，因此没有电脑上那种"进程一死就断网"的硬性 kill switch。** 系统里唯一类似的机制（VPN 配置中的 `includeAllNetworks`）只能由客户端开发者启用，而且有已知问题，主流代理客户端通常没有开放。所以 iPhone 端靠三层保障：**配置层封住泄漏路径，按需求连接缩短断线时间，用检测页验证结果。**

<p align="center"><img src="../images/zh/shadowrocket-setup-zh.png" alt="Shadowrocket 配置、首页、设置三屏，标出八个设置步骤" width="100%"></p>
<p align="center"><sub>Shadowrocket 真实界面，订阅名与流量信息已模糊处理。<br><b>图例：</b>青色框标出要操作的位置，编号与截图下方的步骤一一对应。</sub></p>

## 1. 导入配置

在 [`config/zh-CN/shadowrocket/`](../../config/zh-CN/shadowrocket/) 中选择拓扑，复制该文件在 GitHub 上的 **Raw** 地址：

> **配置** 页 → 右上角 ＋ → 粘贴地址 → 下载 → 点击该配置 → **使用配置**。出现 ✓ 表示正在使用。

也可以用[网页配置生成器](https://areswei.github.io/airtight/generate/?lang=zh)：选 Shadowrocket，在 iPhone 上点「下载」，在「文件」App 里打开并分享到 Shadowrocket，再到「配置」页点它 →「使用配置」。生成器会列出你这套配置需要在 App 内完成的步骤。

也可以用自己的 profile 生成：

```bash
python3 tools/airtight_gen.py profiles/zh-CN/chain.toml -t shadowrocket -o my.conf
```

## 2. 在 App 中完成代理链（链式拓扑必做）

Shadowrocket 的代理链只能在 App 中设置，配置文件写不了。生成器会把需要的步骤写在 `.conf` 文件末尾，例如：

1. 首页右上角 ＋ 添加落地节点（例如住宅 IP 的 socks5），**备注名必须与配置中的一致**，例如 `🏠 落地-US`。
2. 点该节点右侧的 ⓘ 进入 **编辑节点**，往下划到 **代理通过**，在 **代理分组** 里选择 `🛫 前置节点`，再点右上角 **保存**。
3. 回到 **首页**，把 **全局路由** 设为 **配置**。选「代理」时，配置里的规则全部不生效，落地链路和防泄漏规则都不会起作用。

<p align="center"><img src="../images/zh/shadowrocket-chain-zh.png" width="640" alt="Shadowrocket 编辑节点与代理通过页面，标注了设置代理链的四步"></p>
<p align="center"><sub><b>Shadowrocket 中的代理链。</b>左：落地节点的「编辑节点」页。右：「代理通过」列表，顶部是当前所用配置里的代理分组（截图中的分组来自作者自己的配置；换成 Airtight 配置后会看到「🛫 前置节点」）。订阅名与流量信息已模糊处理。</sub></p>

备注名不一致时，对应的服务组会找不到节点，并回落到 `REJECT`：上不了网，但不会漏。

## 3. 配置里已经替你做了什么

| 设置 | 作用 | 不设置的后果 |
|---|---|---|
| `close-if-proxy-chain-missing = true` | 中转丢失时**拒绝连接** | 跳过中转、直连落地，落地服务商会看到你的真实 IP |
| `udp-policy-not-supported-behaviour = REJECT` | 落地不支持 UDP 时丢弃 UDP | UDP 直连出去，QUIC 和语音通话暴露真实 IP |
| `fallback-dns-server` 显式指定为 DoH | 主 DNS 失败时仍用加密 DNS | 留空等于回落到系统 DNS，也就是运营商 |
| `dns-server` 使用海外 DoH，并强制经代理（strict 模式） | 国内的服务商看不到你的任何查询 | — |
| `dns-direct-system = false` | 直连域名也不走系统 DNS | 直连域名的查询暴露给运营商 |
| `hijack-dns` | 拦截应用写死的 8.8.8.8 等 DNS | 部分应用绕过配置直接查询 |
| `ipv6 = false` | 关闭 IPv6 | 节点通常只有 IPv4，IPv6 会直连 |
| `bypass-system = false` | 系统服务也走规则 | iCloud 等系统流量直连 |
| 规则集只用 `no-resolve` 版本 | 匹配规则时不触发本地 DNS 解析 | 每次匹配 IP 规则都要先在本地解析域名 |
| 所有组都不含 `DIRECT` | 节点挂了就断，不回落直连 | 静默直连 |

如果国内网站变慢，可在 profile 中加入：

```toml
[shadowrocket]
dns = "balanced"   # 改用国内 DoH：国内网站更快，但国内 DNS 服务商能看到你查询的域名
```

## 4. App 内的设置

| 位置 | 设置 | 原因 |
|---|---|---|
| 首页 → **全局路由** | **配置** | 其他模式都会绕开配置里的规则 |
| 设置 → 隧道 → **按需求连接** | 开启 | iOS 上最接近 kill switch 的保障：断开后会尽快自动重连 |
| 设置 → 隧道 → **代理** | 代理类型选 `None`（TUN） | 只有全局 TUN 才能接管不认 HTTP 代理的应用 |
| 设置 → 隧道 → **UDP** | 落地支持 UDP 时才开启转发 | 不支持时保持关闭，交给配置里的 `REJECT` 处理 |
| iCloud → **专用代理** | 关闭 | 开启后 Safari 流量会走 Apple 中继，出口与代理不一致 |
| Wi-Fi 详细信息 → **限制 IP 地址跟踪** | 关闭 | 同上 |

## 5. 检测

<p align="center"><img src="../images/zh/checker-result.png#gh-light-mode-only" alt="两部手机上的泄漏检测页：一次密封，7 项全部通过；一次有泄漏，DNS 解析器位于用户所在的国家（模拟数据）" width="100%"><img src="../images/zh/checker-result-dark.png#gh-dark-mode-only" alt="两部手机上的泄漏检测页：一次密封，7 项全部通过；一次有泄漏，DNS 解析器位于用户所在的国家（模拟数据）" width="100%"></p>
<p align="center"><sub><b>检测页结果示例</b>（模拟数据）：一次密封，一次有泄漏。圆环与状态颜色：青色＝通过，红色＝发现泄漏，琥珀色＝无法判断（例如网络不通），灰色＝跳过。</sub></p>

在 iPhone 上开着 Shadowrocket，用 Safari 打开[网页检测页](https://areswei.github.io/airtight/check/?lang=zh)，填入落地 IP 后开始检测。

- 链式拓扑的配置包含**出口探针**规则，检测页的请求会走 AI 服务组，所以测到的就是落地链路的真实出口。
- 「UDP 出口」一项使用 WebRTC 测试，可以直接验证 `udp-policy-not-supported-behaviour` 是否生效。
- 「DNS 解析器」一项可以验证 strict 模式下，DNS 查询确实经代理发出。

## 需要你实测确认的地方

以下行为来自官方手册，但具体效果取决于 App 版本，建议用检测页确认一次：
- 自定义代理组中的 `policy-regex-filter` 能否正确排除落地节点。
- strict 模式下，`dns-server` 的查询是否真的经过代理（检测页的「DNS 解析器」一项应显示海外解析器）。
