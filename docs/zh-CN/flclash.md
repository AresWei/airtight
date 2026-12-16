# FlClash 方案（Windows 为主，兼顾 Android）

[English](../flclash.md) | **简体中文**

FlClash 0.9.5 及更早的版本使用 mihomo 内核；0.9.6（2026 年 12 月）起改用 [Concord](https://github.com/concord-net/concord)，这是一个用 Rust 写的内核，读的还是 Clash 配置。每次推送，CI 都会用 `concord -t` 在桌面和 Android 两种模式下载入每一份预设和每一个覆写脚本，没有任何警告。不过泄漏测试（TUN、DNS、kill switch）目前只在 mihomo 上跑，升级到 0.9.6 后请用[网页检测页](https://areswei.github.io/airtight/check/?lang=zh)检查一次。它支持两种接入方式，**推荐使用覆写脚本**：订阅照常更新，节点保留不动，Airtight 只接管 DNS、TUN、代理组和规则。

| 方式 | 文件 | 适合 |
|---|---|---|
| **覆写脚本**（推荐） | [`config/zh-CN/scripts/<拓扑>.js`](../../config/scripts/) | 已有机场订阅，希望订阅自动更新 |
| 导入 YAML | [`config/zh-CN/topologies/<拓扑>.yaml`](../../config/topologies/) | 把节点直接写进配置的进阶用户 |

两种方式的效果完全一致：CI 会实际执行 JS 脚本，并与 YAML 版本逐字段比对。

## Windows：完整步骤

<p align="center"><img src="../images/zh/flclash-tools-zh.png" alt="FlClash 工具页：进阶配置" width="100%"></p>
<p align="center"><img src="../images/zh/flclash-profiles-zh.png" alt="FlClash 配置页：右键订阅卡片" width="100%"></p>
<p align="center"><sub><b>FlClash Windows 版：脚本放在哪里。</b>FlClash 0.9.5 Windows 版真实界面。0.9.6 的菜单名称相同（已对照其 <code>arb/intl_zh.arb</code>），但导航和图标有改版，界面看起来可能略有不同。订阅名与流量信息已模糊处理。<br><b>图例：</b>青色框标出要操作的位置；截图下方带编号的一行是对应步骤，圆点行是同一页里还要检查的设置。</sub></p>

### 1. 生成你的配置

最省事的是用[网页配置生成器](https://areswei.github.io/airtight/generate/?lang=zh)：选 FlClash，直接复制或下载脚本。也可以直接使用预设，或者复制一份 profile，填入你的落地信息后生成：

```powershell
python tools\airtight_gen.py profiles\chain.toml -t mihomo-js -o my-airtight.js
```

### 2. 在 FlClash 中启用脚本

以下菜单名称取自 FlClash 0.9.x 的官方中文翻译。

1. **工具 → 进阶配置 → 脚本** → 添加，名称填 `Airtight`，粘贴 `my-airtight.js` 的全部内容并保存。
2. **配置** → **在订阅卡片上点右键**（手机上长按）→ **扩展** → **脚本** → **扩展脚本** → 选择 `Airtight`。
3. **工具 → 进阶配置 → DNS**：**覆写项**保持为空。FlClash 的说明是"添加的项覆写 URL 和文件配置的 DNS"，一旦添加，就会替换掉 Airtight 的 DNS 设置。
4. **虚拟网卡**：在仪表盘上开启（或在 **工具 → 进阶配置 → 网络** 里开启）。FlClash 提示"虚拟网卡仅在管理员模式生效"，请以管理员身份运行 FlClash。
5. IPv6 保持关闭。

### 3. kill switch

FlClash 在 Windows 上把运行配置写在 `%APPDATA%\com.follow\clash\config.yaml`，订阅保存在同目录的 `profiles\` 下。kill switch 能自动找到它们：

```powershell
.\killswitch\windows\airtight.ps1 Detect          # 应能看到 com.follow\clash 下的配置
.\killswitch\windows\airtight.ps1 Doctor
.\killswitch\windows\airtight.ps1 Up -Config auto
```

链式代理的落地节点会被识别出来，并且**不会**放行直连，只放行机场（第一跳）节点。

kill switch 开启时，直连的网站（所在国家的网站，或人在国内时的国内网站）照常可用：Windows 上 FlClash 通过它的辅助服务启动内核，内核以 SYSTEM 运行，kill switch 会放行。`Doctor` 会确认这一点（显示「代理内核以 SYSTEM 运行」）。

### 4. 检测

```powershell
python check\airtight_check.py --expect-exit <落地IP> --kill-cmd "taskkill /F /IM FlClashCore.exe"
```

也可以在浏览器中打开[网页检测页](https://areswei.github.io/airtight/check/?lang=zh)。它会额外检查浏览器层面的 WebRTC UDP 出口。

## FlClash 特有的注意点

| 问题 | 说明 | 处理 |
|---|---|---|
| DNS「覆写项」 | 进阶配置 → DNS 里添加的项会替换配置中的 DNS | 保持为空 |
| 「系统代理」模式 | 只有遵守系统代理设置的程序会走代理，其他程序直连 | 用 TUN，不要只开系统代理 |
| 便携版的配置目录 | 便携版仍把配置写在 `%APPDATA%\com.follow\clash` | kill switch 的 auto 模式照常可用 |
| 切换订阅 | 新订阅的节点 IP 不在白名单中 | 切换后执行 `Refresh` |
| 自己加的规则（0.9.6 及以后） | 只要有一条 Concord 读不懂的规则（比如未知的规则类型、超过 65535 的端口），它就会拒绝整份配置，改用一份空配置，所有流量都直连 | 用[配置体检](https://areswei.github.io/airtight/audit/?lang=zh)，或用 `concord -t -c config.yaml`（[Concord 下载](https://github.com/concord-net/concord/releases)）检查改过的配置 |

## Android

脚本与 Windows 通用，步骤相同：在「工具 → 进阶配置 → 脚本」中添加脚本，在「配置 → 长按订阅 → 扩展」中挂上脚本，DNS 覆写项保持为空，然后开启 VPN。kill switch 交给系统完成：

1. **设置 → 网络和互联网 → VPN → FlClash 旁的齿轮**
2. 打开 **始终开启的 VPN**
3. 打开 **屏蔽未使用 VPN 的连接**

两个开关都要打开，FlClash 断开时，所有应用才会无法联网。这项限制由 Android 系统执行，对 FlClash、Clash Meta for Android、SFA、Hiddify 等所有 VPN 类客户端都有效。不过 Android 的联网检测流量不受此限制，这是系统设计，与客户端无关。

另外，FlClash 的「访问控制 / 分应用代理」中被排除的应用会直连，属于主动开的口子，请只排除确实需要直连的应用。
