# 桌面应用

[English](../app.md)

把三个工具放进一个窗口：生成配置、体检配置、检测泄漏。可以离线使用，还能做到网页做不到的事：把配置直接交给代理客户端。

用一行命令安装。脚本会从[发布页](https://github.com/AresWei/airtight/releases)下载安装包，与发布页的 `SHA256SUMS` 比对后，为当前用户安装：

```powershell
# Windows（PowerShell）
irm https://raw.githubusercontent.com/AresWei/airtight/main/app/install.ps1 | iex
```

```bash
# macOS 和 Linux
curl -fsSL https://raw.githubusercontent.com/AresWei/airtight/main/app/install.sh | bash
```

也可以自己从发布页下载：

| 系统 | 文件 |
|---|---|
| Windows | `Airtight_…_x64-setup.exe` |
| macOS（Intel 和 Apple 芯片通用） | `Airtight_…_universal.dmg` |
| Linux | `.AppImage`、`.deb` 或 `.rpm` |

应用没有代码签名。用上面的命令安装时不会弹警告；用浏览器下载的话，首次启动时系统会提示：

- **Windows**：出现「Windows 已保护你的电脑」→ 点**更多信息** → **仍要运行**。
- **macOS**：先打开一次，然后到**系统设置 → 隐私与安全性**，点**仍要打开**。

可以验证下载的文件确实由本仓库的 CI 从对应标签的源码构建：

```bash
gh attestation verify Airtight_0.5.0_x64-setup.exe -R AresWei/airtight
```

也可以与发布页里的 `SHA256SUMS` 比对。

## 一键导入

回答四个问题，选好客户端，点**导入**。

| 客户端 | 会发生什么 |
|---|---|
| FlClash、Clash Verge Rev、Clash Party | 客户端打开并提示添加配置「Airtight」。选中它，开启 TUN |
| 其他 mihomo 客户端 | 得到一个本机地址，作为配置添加即可 |
| sing-box（macOS） | sing-box App 提示添加远程配置「Airtight」。选中后启动。Windows 和 Linux 没有 sing-box App，请下载文件后用命令行运行 |
| Shadowrocket（iPhone） | 显示二维码。用 iPhone 相机扫描，在 Shadowrocket 中打开 |

配置是怎么传过去的：

- **给本机的代理客户端**：客户端从 `127.0.0.1` 获取，地址以一段随机密钥开头。除此之外没有任何服务器。订阅链接和落地密码会写进配置，只留在这台电脑上。
- **给 iPhone**：手机通过 Wi-Fi 从这台电脑获取，每次都是新地址，五分钟后失效。文件在局域网内是明文传输的，所以在公共或多人共用的 Wi-Fi 下，请改为下载文件后用隔空投送发送。

一键导入用的是完整配置文件，它会自己下载订阅，所以需要填写订阅链接。sing-box 不能自己下载订阅，所以由应用下载一次你的 Clash 订阅（也可以粘贴内容或打开文件），把节点写进配置：机场更换节点后重新导入即可。「保护与自检」页能找到命令行运行的 sing-box 的配置；在 macOS 上使用 sing-box App 时，请在终端里用下载的文件开启 kill switch（`sudo ./airtight.sh up --config airtight.json`）。客户端之后会从同一个本机地址更新配置；更新时请保持 Airtight 打开，或者修改答案后重新导入。

## 保护与自检

**保护与自检**页面可以直接开关 kill switch，不用打开终端。

- **开启**前会先说明会发生什么：代理停止时整台电脑断网；重启电脑后仍然有效；其他 VPN 会被拦住；以及应用打不开时怎么恢复。勾选「我已了解」后，系统会要求输入密码（Windows 上是 UAC 确认）。开启前请确认代理客户端正在运行并已连上。
- **关闭**、**暂停 2 分钟**（用于 Wi-Fi 登录页）和**诊断**也一样。
- **实测泄漏**（kill switch 开启时显示）运行 kill switch 的 `selftest`：绕开代理直接从网卡往外连，告诉你拦住了几次、漏出去几次。不改任何东西；和诊断一样需要输入密码。
- **自动实测。** 守护自己实测过（换网络后、唤醒后或规则恢复后）时，卡片会显示时间、起因和拦住的次数；有漏出就显示为警告。kill switch 关闭时不显示。
- **漏出时弹系统通知。** 应用开着时每 10 秒看一次这个结果；新结果里有漏出，就弹一次系统通知（应用启动时已有的漏出结果也会提醒一次），语言跟页面一致。页面本身没有通知权限，只有应用自己的代码能发。
- **开机自动启动，关窗口后留在托盘**（默认关闭）。打开后，应用开机时启动但不弹窗口，点托盘图标打开（托盘菜单里也能退出）；关窗口只是隐藏而不退出，漏出通知照样能收到。是否开启只记在系统的开机启动项里，而且只属于当前用户（应用以管理员身份运行也一样）：macOS 的登录项、Windows 当前用户的 Run 键、Linux 的 `~/.config/autostart`（Linux 托盘需要大多数桌面自带的 AppIndicator 库）。目前在托盘运行时再打开一次应用，会多出一个窗口。
- **网络与其他 VPN** 保存每次开启都会用的设置：只在可信网络里放行局域网（配合**信任当前网络**和**不再信任当前网络**）、允许连接的其他 VPN 服务器，以及 macOS 和 Linux 上的「放行任意 TUN 网卡」。修改需要管理员权限；保护开着时，规则会立即重建。免密助手和命令行用的是同一份设置。
- **以系统身份运行的后台程序**（Windows）。kill switch 放行 SYSTEM，是为了让服务模式下的客户端照常直连本地网站，但这也会让其他以 LocalSystem 运行的服务在代理停掉时直接连出去。这张卡片列出其中的第三方服务（Microsoft Defender 自己的服务会被识别，不计入），代理客户端自己的服务默认不勾，点**应用**后一次管理员确认就能拦住勾选的服务。详见 [Windows 指南](windows.md)。
- kill switch 脚本内置在应用里。以管理员身份运行前，应用只读一次脚本，用应用里的副本核对 SHA-256，磁盘上被改过的脚本一律拒绝运行；通过后，从只有管理员能写的文件夹运行这份内容（Windows 上是 `Program Files\Airtight Kill Switch\run`，macOS 和 Linux 上是只有 root 能访问的临时文件夹）。
- 系统为深色时，应用和网页也随之变深（取决于网页视图是否报告；Linux 需较新、支持桌面门户的 WebKitGTK）。

**完整自检**在最容易泄漏的几个时刻各跑一遍泄漏检测，每个事件由你动手完成：

| 步骤 | 运行前你要做的 |
|---|---|
| 基线 | 不用做什么：代理已连上，kill switch 已开启 |
| 切换网络 | 断开 Wi-Fi 再连上，或换到手机热点 |
| 休眠唤醒 | 让电脑睡眠至少一分钟再唤醒 |
| 重启代理 | 退出代理客户端再重新打开 |
| 故障演练 | 退出代理客户端，先不要打开：这时不能有任何流量出去 |

结论只有三种：**已确立**（每一步都运行并通过）、**已违反**（任何一步发现泄漏）、**证据不足**（没发现泄漏，但有步骤被跳过或没能完成，所以不算通过）。**复制报告**会生成一份文字总结，方便保存或发给别人；里面含有出口 IP。

## 自己构建

```bash
cd app
npm ci
npx tauri build        # 需要 Rust；Linux 上还需要 libwebkit2gtk-4.1-dev 和 libgtk-3-dev
```

页面来自 `docs/`，与网站是同一份文件。`app/build-ui.mjs` 负责复制它们，并把 Pyodide 和 Python 源码打包进应用，所以不会从 CDN 加载任何内容。
