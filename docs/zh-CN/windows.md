# Windows 方案

[English](../windows.md) | **简体中文**

> 适用：Windows 10 / 11（x64、ARM64）。所有命令在**管理员 PowerShell** 中执行。
> 客户端菜单名称会随版本变化，下文以功能描述为准。

## 推荐组合

| 客户端 | 内核 | 使用 Airtight 配置 | kill switch | 说明 |
|---|---|---|---|---|
| **Clash Verge Rev**（推荐） | mihomo | 全局扩展配置（Merge） | `-Config auto` | 需安装「服务模式」才能开启 TUN |
| Clash Party（原 Mihomo Party） | mihomo | 覆写（YAML），设为全局 | `-Config auto` | 同样需要以服务或管理员方式运行 TUN |
| **FlClash** | mihomo（0.9.5 及更早）、Concord（0.9.6 起） | **覆写脚本**（`config/zh-CN/scripts/*.js`） | `-Config auto` | 详见 [FlClash 方案](flclash.md) |
| sing-box（命令行） | sing-box | 用 `-t sing-box` 生成 | `-Config auto` | 以管理员身份运行才能开启 TUN |
| v2rayN | Xray / sing-box | ✗（配置格式不同） | `-NodesFile` | 只能用 kill switch 与检测脚本，DNS 需在 v2rayN 内自行配置 |

## 三步上手

<p align="center"><img src="../images/zh/how-it-works.svg#gh-light-mode-only" alt="工作原理" width="100%"><img src="../images/zh/how-it-works-dark.svg#gh-dark-mode-only" alt="工作原理" width="100%"></p>
<p align="center"><sub><b>工作原理。</b>左：代理正常运行，应用流量经 TUN 进入内核，再从第一跳节点出去。右：内核被杀，TUN 随之消失。没有 Airtight 时，应用会回落到物理网卡、暴露真实 IP；有 Airtight 时，网卡上的防火墙不放任何流量出去。<br><b>图例：</b>绿色＝受保护的路径或被放行的流量 · 红色＝泄漏或被拦截的流量 · 灰色虚线＝已经停止的组件。</sub></p>

```powershell
# 0. 允许本次会话运行脚本
Set-ExecutionPolicy -Scope Process Bypass

# 1. 在客户端中导入 config/zh-CN/topologies/ 下你选的拓扑，开启 TUN，然后：
.\killswitch\windows\airtight.ps1 Detect      # 确认识别到内核、配置文件和 TUN 网卡
.\killswitch\windows\airtight.ps1 Doctor      # 先看系统层面有哪些隐患

# 2. 启用 kill switch
.\killswitch\windows\airtight.ps1 Up -Config auto

# 3. 检测（需要 Python 3.8+）
python check\airtight_check.py --kill-cmd "taskkill /F /IM verge-mihomo.exe"
```

防火墙规则**重启后仍然有效**：开机后、代理启动前的这段时间同样受保护，无需额外安装服务。

<p align="center"><img src="../images/zh/killswitch-commands.svg#gh-light-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"><img src="../images/zh/killswitch-commands-dark.svg#gh-dark-mode-only" alt="kill switch 命令：detect、doctor、up、install，以及 status、refresh、pause、down" width="100%"></p>
<p align="center"><sub><b>kill switch 命令。</b>上排按从左到右的顺序执行一次；下排是日常会用到的命令。粗体为 Linux / macOS 命令，灰色为 Windows 对应写法。Windows 防火墙规则重启后自动保留，因此没有 install 这一步。</sub></p>

**在自己电脑上实测。** 开启 kill switch 后运行 `.\killswitch\windows\airtight.ps1 Selftest`，它会绕开 TUN、直接从网卡往外连，数一数漏出去几次，不改任何东西。结果为 0 说明保护有效；有连出去的会逐条列出。默认试 1.1.1.1 和 1.0.0.1 的 80 端口，可用 `-To IP:端口` 指定；故意放行的地址（节点、局域网、引导 DNS）会跳过。kill switch 关着时它拒绝运行，因为连通了就会暴露真实地址。

**守护会自己实测。** 装了守护（`InstallGuard`）以后，每当网络变了、电脑唤醒、或守护刚把规则恢复，它会跑同样的探测，结果写在 `guard.json` 旁边的 `selftest.json`；`Status` 会显示，应用里也能看到。守护以 SYSTEM 运行，而规则默认放行 SYSTEM（好让服务模式的客户端照常工作），所以它改用 LOCAL SERVICE 账户去连，所有拦截规则对这个账户都生效：在 `\Airtight\` 下建一个脚本固定的一次性任务，拿到结果就删掉，结果只写进 SYSTEM、管理员和 LOCAL SERVICE 才能改的文件夹。

## kill switch 放行什么、拦什么

<p align="center"><img src="../images/zh/killswitch-rules.svg#gh-light-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"><img src="../images/zh/killswitch-rules-dark.svg#gh-dark-mode-only" alt="kill switch 在 Linux、macOS、Windows 上放行与拦截的出站流量对照表" width="100%"></p>
<p align="center"><sub><b>kill switch 放行与拦截。</b>每行是一类出站流量；绿色 ✓＝放行，红色 ✗＝拦截。三列分别是各系统上实现这一行的规则或集合，名称与 <code>status</code> 输出及防火墙界面里看到的一致。</sub></p>

随时可以用 `.\killswitch\windows\airtight.ps1 Status` 查看规则，或打开 **高级安全 Windows Defender 防火墙 → 出站规则**，按组 `Airtight` 筛选。

**直连的网站**（所在国家的网站，或人在国内时的国内网站）由代理内核自己打开。主拦截规则会跳过以 SYSTEM 运行的进程，所以只要内核在客户端的**服务模式**下运行，这些网站照常可用，其他程序仍被拦截。`Doctor` 会显示内核以哪个账户运行。`-NoCoreDirect` 连 SYSTEM 也拦截。落地节点对所有程序（包括内核）始终拦截。

**其他以 SYSTEM 运行的服务。** 放行 SYSTEM 也就放行了所有以 LocalSystem 运行的服务，不只是内核，所以第三方服务（更新程序、同步程序、某个应用自带的后台服务）在内核或 TUN 停掉时可以直接连出去。`-BlockServices` 给你列出的每个服务各加一条自己的拦截规则，按服务 SID 匹配，网卡和地址与主拦截规则相同；内核和其他 SYSTEM 进程照常直连，没列出的服务不会被拦。问题由 [#1](https://github.com/AresWei/airtight/issues/1) 报告。

1. `.\airtight.ps1 Doctor` 列出自动启动或正在运行的第三方 LocalSystem 服务，并逐个说明规则能否匹配它。Microsoft Defender 自己的服务（WinDefend、MDCoreSvc、WdNisSvc、Sense）也会列出但不计入，前提是服务直接运行 Defender 文件夹里、经签名的 Defender 自己的程序，且不带参数；其他由 Microsoft 签名的服务（SQL Server、Office 等）与其他服务一样计入。
2. `.\airtight.ps1 Up -Config auto -BlockServices CoworkVMService`（多个服务：`A,B`）。Refresh、守护和可信局域网切换都会保留这份列表；重新执行 `Up` 时需要再写一次。
3. 桌面应用和助手的 `Up` 不带参数，请写进策略：`.\airtight.ps1 Policy -Key block-services -Value CoworkVMService -Apply`。

用桌面应用的话，「保护与自检」页替你做第 1 步和第 3 步：kill switch 下方的「以系统身份运行的后台程序」卡片列出同样的服务（`.\airtight.ps1 Services` 以 JSON 输出，不需要管理员权限），代理客户端自己的服务默认不勾，没有服务 SID 的会说明为什么拦不住并给出 `sc.exe sidtype` 命令；点「应用」把勾选的写进 `block-services`，只输一次密码。已安装的守护运行的脚本与本应用不同时，卡片会提供「重新安装守护」。

限制：
- 没有服务 SID 的服务无法与其他 SYSTEM 进程区分；`Up` 会提示，规则照样加上。`sc.exe sidtype 服务名 unrestricted` 并重启该服务即可让它有服务 SID（这会改动该服务自身的配置）；否则只有 `-NoCoreDirect` 能拦住它。
- `Up` 拒绝拦截运行中内核所属的服务；没有内核在运行时，对看起来像代理客户端的服务给出提示，因为拦截它会挡住直连（DIRECT）。用了 `-NoCoreDirect` 时 SYSTEM 本来就被拦截，不再另加服务规则。
- 寄宿在 `svchost.exe` 中的第三方服务 `Doctor` 不会列出，这里也不涵盖。
- 服务所带虚拟机的流量（例如 CoworkVMService 背后的 Hyper-V 虚拟机）走 NAT，不经过该服务，这些规则管不到；见 [Windows 特有的泄漏路径](#windows-特有的泄漏路径) 里 Hyper-V 那一行。
- 装了守护或助手时，更新 Airtight 后请重新执行一次 `InstallGuard` / `InstallHelper`：旧副本（在 `%ProgramFiles%\Airtight Kill Switch\bin`，2.1 及更早版本在 `%ProgramFiles%\Airtight`）重建服务规则时会丢掉筛选条件（规则会变成封锁全部 SYSTEM），也会忽略 `block-services`。这个副本与你运行的脚本不一致时，`Up` 和应用里的卡片都会提示。

## 客户端设置要点

### Clash Verge Rev
1. **设置 → 服务模式 → 安装**。不安装服务时 TUN 无法开启，或者只能以管理员身份运行。
2. **设置 → TUN 模式**：开启，堆栈选 `Mixed` 或 `gVisor`，打开「严格路由」。
3. **订阅 → 全局扩展配置**：粘贴 Airtight 生成的 YAML，保存后重新激活订阅。
4. 如果设置里有 **DNS 覆写**开关并处于开启状态，Verge 会用自己的 DNS 配置替换 Airtight 的 DNS 段。请关闭它，或者把其中的上游改成与 Airtight 一致（海外 DoH 为默认上游，国内 DoH 仅用于 `geosite:cn`，不使用 fallback）。
5. 「IPv6」保持关闭。

### Clash Party
1. 在内核设置中开启 TUN，按提示授权或安装服务。
2. **覆写 → 新建 YAML**：粘贴 Airtight 配置，并设为全局启用（对所有订阅生效）。
3. 关闭客户端中「接管 / 控制 DNS」一类的选项，或保持其内容与 Airtight 一致。

### FlClash
完整步骤见 **[FlClash 方案](flclash.md)**。要点：在「工具 → 进阶配置 → 脚本」中添加脚本，在「配置 → 右键订阅 → 扩展」中挂上脚本，DNS「覆写项」保持为空，以管理员身份开启「虚拟网卡」。kill switch 的 `-Config auto` 能自动找到 `%APPDATA%\com.follow\clash`。

### v2rayN（Xray / sing-box 内核）
Airtight 生成的是 mihomo 配置，v2rayN 不能直接使用。可以这样配合：
- 在 v2rayN 中开启 TUN，路由选择「绕过大陆」一类的预设，并把远程 DNS 设为 DoH（海外）。
- 把节点 IP 写入 `nodes.txt`，然后执行 `.\airtight.ps1 Up -NodesFile nodes.txt`。
- 用检测脚本验证。

## Windows 特有的泄漏路径

| 泄漏路径 | 原因 | Airtight 的处理 | 你还可以做 |
|---|---|---|---|
| **智能多宿主名称解析** | Windows 会同时向所有网卡（包括物理网卡上的路由器 DNS）发送查询，谁先回复就用谁 | 封锁物理网卡发往局域网的 53/853 端口 | 组策略：计算机配置 → 管理模板 → 网络 → DNS 客户端 → 关闭智能多宿主名称解析 |
| IPv6 / Teredo | 节点大多只有 IPv4，IPv6 直接走运营商 | 阻断物理网卡上的 `2000::/3` | `netsh interface teredo set state disabled`；在网卡属性中取消勾选 IPv6 |
| **WSL2（NAT 模式）** | WSL 流量经 Hyper-V NAT 转发，不一定受主机防火墙出站规则约束 | `Doctor` 会提示 | 在 `%USERPROFILE%\.wslconfig` 中写入 `[wsl2]` 和 `networkingMode=mirrored` |
| Hyper-V / Docker Desktop 虚拟机 | 虚拟机通过 vEthernet NAT 出网 | `Doctor` 会提示 | 在虚拟机内也使用代理，或在虚拟机内运行 Airtight（Linux 版） |
| 浏览器安全 DNS（DoH） | 浏览器自带 DoH 绕过系统 DNS | 配置中封锁常见 DoH 域名与 853 端口 | 在浏览器设置中关闭「使用安全 DNS」 |
| WebRTC | 浏览器通过 STUN 暴露 IP | TUN 接管 UDP；链式代理时封锁该服务的 UDP | 浏览器扩展限制 WebRTC |
| 新插入的网卡（USB 共享、扩展坞） | 规则只绑定了启用时已存在的物理网卡 | — | 接入新网卡后执行 `Refresh` |

## 日常操作

Windows 显示语言为中文时提示自动显示中文；也可以先执行 `$env:AIRTIGHT_LANG='zh'` 强制中文。

| 场景 | 命令 |
|---|---|
| 机场更新了节点 IP，代理连不上 | `.\airtight.ps1 Refresh` |
| 酒店 / 机场 Wi-Fi 需要网页认证 | `.\airtight.ps1 Pause -Seconds 120`（到时或按 Ctrl-C 自动恢复） |
| 暂时完全关闭 | `.\airtight.ps1 Down` |
| 查看状态 | `.\airtight.ps1 Status` |

## 其他 VPN 与可信网络

**和其他 VPN 共存。** TUN、TAP、WireGuard 网卡本来就不拦截，但其他 VPN 连自己服务器的流量走的是物理网卡，所以会被拦。`-AllowVpn 主机`（可多个）让它连上那台服务器；其余流量仍被拦截，落地节点即使写进去也照样拦截。

**只在家里放行局域网。** 加 `-TrustedLan` 后，局域网（打印机、NAS、路由器管理页）只在你标记过的网络上放行；网络按路由器的 MAC 地址识别。其他网络上局域网也会被封锁。换网络时，守护只在 Up 时保存的两套规则之间切换。

```powershell
.\airtight.ps1 Up -Config auto -TrustedLan
.\airtight.ps1 Trust -Label 家里       # 标记当前网络；Untrust 取消，Networks 列出
```

**每次 Up 都会用的设置：策略文件。** `Policy -Key 键 -Value 值` 把设置存进 `%ProgramData%\Airtight\policy`（只有 SYSTEM 和管理员能改，所有人可读），之后每次 `Up` 和 `Refresh` 都会把它加到你输入的参数上。键：`trusted-lan on|off`、`allow-vpn "主机 主机"` 和 `block-services "服务名 服务名"`；值为 `off` 或空表示删除该键，`Policy` 查看，`Policy -Reset` 删除整个文件。其他人能改的策略文件会被忽略。桌面应用的开关和助手用的是同一个文件。修改从下次 `Up` 或 `Refresh` 起生效；加上 `-Apply`，保护开着时会立即重建规则（桌面应用就是这样做的，所以改一次设置只输一次密码）。

```powershell
.\airtight.ps1 Policy -Key trusted-lan -Value on
.\airtight.ps1 Refresh                 # kill switch 开着时立即生效
```

## 守护与助手（可选）

**守护：规则被改动时自动恢复。** SYSTEM 计划任务 `\Airtight\Guard` 每 5 秒检查一次 kill switch：规则缺失或被其他程序、防火墙工具改动时，重新应用你上次开启时的规则。它只用 Up 或 Refresh 时保存的内容，不做 DNS 查询、不加新地址，所以只会恢复或收紧，不会放宽。它不会自行开启 kill switch：执行 Down 之后它什么都不做。Pause 即使进程被结束，也会按时恢复。最近一次结果写在 `%ProgramData%\Airtight\guard.json`，桌面应用会显示。

```powershell
.\airtight.ps1 InstallGuard      # 卸载：.\airtight.ps1 UninstallGuard
```

**助手：开启、关闭、暂停不再弹出密码框。** 默认关闭。一组 SYSTEM 计划任务 `\Airtight\Up`、`UpNoCoreDirect`、`Down`、`Pause`、`Refresh`、`Status`、`Trust`、`Untrust`（仅当前网络），只有这一个用户可以启动（不能修改）；每个任务运行 `%ProgramFiles%\Airtight Kill Switch\bin` 里副本的固定命令（普通用户可读，只有管理员能改），不接受参数，输出写到 `helper-<名称>.txt`。桌面应用只在已安装的副本与应用内置的脚本逐字节一致时才使用它，否则照旧请求管理员权限。不开任何网络端口。

```powershell
.\airtight.ps1 InstallHelper -User $env:USERNAME      # 卸载：.\airtight.ps1 UninstallHelper
```

**MSI 安装的应用打不开？** 用 2.1 或更早版本安装守护或助手时，会把应用自己的文件夹 `%ProgramFiles%\Airtight` 锁成只有管理员能访问。在管理员 PowerShell 中执行 `icacls "C:\Program Files\Airtight" /reset /T`；或者装上这个版本后，右键「以管理员身份运行」打开应用，点「诊断」：每个需要管理员权限的命令都会恢复这个文件夹的权限。然后重新执行 `InstallGuard` / `InstallHelper`，副本会搬到 `%ProgramFiles%\Airtight Kill Switch\bin`。

## 断网后如何恢复

kill switch 的设计是"宁断勿漏"，所以代理没运行时上不了网是正常现象。如果需要紧急恢复：

1. 管理员 PowerShell：`Remove-NetFirewallRule -Group Airtight`
2. 或者打开「高级安全 Windows Defender 防火墙 → 出站规则」，筛选组 `Airtight`，删除或禁用这些规则。
3. 如果连 PowerShell 都无法正常使用，进入安全模式后执行第 1 步。
