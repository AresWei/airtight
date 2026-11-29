# FlClash 方案（Windows 为主，兼顾 Android）

[English](../flclash.md) | **简体中文**

FlClash 使用 mihomo 内核，可以直接使用 Airtight 的配置。它支持两种接入方式，**推荐使用覆写脚本**：订阅照常更新，节点保留不动，Airtight 只接管 DNS、TUN、代理组和规则。

| 方式 | 文件 | 适合 |
|---|---|---|
| **覆写脚本**（推荐） | [`config/scripts/<拓扑>.js`](../../config/scripts/) | 已有机场订阅，希望订阅自动更新 |
| 导入 YAML | [`config/topologies/<拓扑>.yaml`](../../config/topologies/) | 把节点直接写进配置的进阶用户 |

两种方式的效果完全一致：CI 会实际执行 JS 脚本，并与 YAML 版本逐字段比对。

## Windows：完整步骤

<p align="center"><img src="../images/zh/setup-flclash-windows.svg" alt="FlClash Windows 设置流程" width="100%"></p>

### 1. 生成你的配置

直接使用预设，或者复制一份 profile，填入你的落地信息后生成：

```powershell
python tools\airtight_gen.py profiles\chain.toml -t mihomo-js -o my-airtight.js
```

### 2. 在 FlClash 中启用脚本
1. **配置** 页 → 右上角 **脚本** → 新建，粘贴 `my-airtight.js` 的全部内容并保存。
2. 回到订阅，在其设置中选择使用这个脚本覆写。
3. **关闭 FlClash 自带的「覆写 DNS」**。开启状态下，它会用自己的 DNS 设置替换脚本中的 DNS 段，海外 DoH 默认上游、`respect-rules` 等防泄漏设置都会失效。
4. **设置 → 虚拟网卡 / TUN**：开启。首次开启需要授予管理员权限。
5. IPv6 保持关闭。

> 各版本的菜单名称可能不同，以功能为准。

### 3. kill switch

FlClash 在 Windows 上把运行配置写在 `%APPDATA%\com.follow\clash\config.yaml`，订阅保存在同目录的 `profiles\` 下。kill switch 能自动找到它们：

```powershell
.\killswitch\windows\airtight.ps1 Detect          # 应能看到 com.follow\clash 下的配置
.\killswitch\windows\airtight.ps1 Doctor
.\killswitch\windows\airtight.ps1 Up -Config auto
```

链式代理的落地节点会被识别出来，并且**不会**放行直连，只放行机场（第一跳）节点。

### 4. 检测

```powershell
python check\airtight_check.py --expect-exit <落地IP> --kill-cmd "taskkill /F /IM FlClashCore.exe"
```

也可以在浏览器中打开[网页检测页](../check/?lang=zh)。它会额外检查浏览器层面的 WebRTC UDP 出口。

## FlClash 特有的注意点

| 问题 | 说明 | 处理 |
|---|---|---|
| 「覆写 DNS」开关 | 会整体替换配置中的 DNS 段 | 关闭 |
| 「系统代理」模式 | 只有遵守系统代理设置的程序会走代理，其他程序直连 | 用 TUN，不要只开系统代理 |
| 便携版的配置目录 | 便携版仍把配置写在 `%APPDATA%\com.follow\clash` | kill switch 的 auto 模式照常可用 |
| 切换订阅 | 新订阅的节点 IP 不在白名单中 | 切换后执行 `Refresh` |

## Android

脚本与 Windows 通用，步骤相同：粘贴脚本、关闭「覆写 DNS」、开启 VPN。kill switch 交给系统完成：

1. **设置 → 网络和互联网 → VPN → FlClash 旁的齿轮**
2. 打开 **始终开启的 VPN**
3. 打开 **屏蔽未使用 VPN 的连接**

两个开关都要打开，FlClash 断开时，所有应用才会无法联网。这项限制由 Android 系统执行，对 FlClash、Clash Meta for Android、SFA、Hiddify 等所有 VPN 类客户端都有效。不过 Android 的联网检测流量不受此限制，这是系统设计，与客户端无关。

另外，FlClash 的「访问控制 / 分应用代理」中被排除的应用会直连，属于主动开的口子，请只排除确实需要直连的应用。
