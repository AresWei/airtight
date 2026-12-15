# Changelog

Release notes are taken from this file: the section for a version becomes its GitHub release.

## [Unreleased]

- **sing-box output: `ws-opts` now follow mihomo.** `v2ray-http-upgrade: true` becomes an `httpupgrade` transport; it was written as WebSocket, which fails against an HTTPUpgrade server. `?ed=2048` in a ws path comes off the path and is sent as early data in `Sec-WebSocket-Protocol`, as mihomo does, and `?ed=0` turns early data off. `max-early-data` without `early-data-header-name` keeps the early data in the path instead of forcing a header. A node whose early data length is over sing-box's limit is left out, instead of breaking the whole config.

中文说明：

- **sing-box 输出：`ws-opts` 按 mihomo 的行为转换。** `v2ray-http-upgrade: true` 现在转成 `httpupgrade` 传输；之前写成 WebSocket，HTTPUpgrade 服务端连不上。ws 路径里的 `?ed=2048` 会从路径中去掉，改为通过 `Sec-WebSocket-Protocol` 发送早期数据，和 mihomo 一致；`?ed=0` 则关闭早期数据。只写 `max-early-data`、没写 `early-data-header-name` 时，早期数据留在路径里，不再强行改放请求头。早期数据长度超出 sing-box 上限的节点会被略去，不会让整份配置失效。

## [2.3.0]

- **sing-box output.** The generator writes a sing-box config (1.12 or later) with the same routing and leak rules as the mihomo one: fake-IP DNS through the proxy, IPv6, DoH and DNS over TLS refused, rule sets downloaded through the proxy, a strict TUN. sing-box can't take nodes from a provider's subscription by itself, so the provider's nodes come from its Clash (or sing-box) subscription and are converted (Shadowsocks, VMess, VLESS with Reality, Trojan, Hysteria 2, TUIC, AnyTLS, SOCKS, HTTP; the rest are listed and left out). On the command line: `-t sing-box --nodes-from FILE_OR_URL`, and `--linux` on Linux. The web generator reads a pasted or opened subscription; the app can also download it from the link and import the result into the sing-box app on macOS in one click. CI checks every output with `sing-box check`, on 1.12 and the latest release.
- **The kill switch reads sing-box configs** on Linux, macOS and Windows: first hops, landings (a node whose detour is another proxy), WireGuard peers, the DNS servers that go direct, and on Linux the TUN and `route.default_mark`. `--config auto` finds a running sing-box core and its usual config folders, and `doctor` on Linux warns when direct rules have no `default_mark`.

中文说明：

- **生成器支持 sing-box。** 生成的 sing-box 配置（1.12 及以上）与 mihomo 版的分流和防泄漏规则一致：DNS 走代理的 fake-IP，拒绝 IPv6、DoH 和 DNS over TLS，规则集经代理下载，TUN 为严格模式。sing-box 不能自己从机场订阅里取节点，所以机场节点从 Clash（或 sing-box）订阅里读取并转换（Shadowsocks、VMess、带 Reality 的 VLESS、Trojan、Hysteria 2、TUIC、AnyTLS、SOCKS、HTTP；其余类型会列出并跳过）。命令行：`-t sing-box --nodes-from 文件或链接`，Linux 上加 `--linux`。网页生成器读取粘贴或打开的订阅；应用还能直接从链接下载订阅，并在 macOS 上一键导入 sing-box App。CI 用 1.12 和最新版的 `sing-box check` 检查每一份输出。
- **kill switch 能读取 sing-box 配置**（Linux、macOS、Windows）：第一跳、落地（detour 指向另一个代理的节点）、WireGuard 对端、直连的 DNS 服务器，Linux 上还有 TUN 和 `route.default_mark`。`--config auto` 能找到正在运行的 sing-box 内核及其常用配置目录；Linux 上的 `doctor` 会在有直连规则但没有 `default_mark` 时提醒。

## [2.2.1]

- **Windows: what was left from 2.2.0's review.** The app's own Windows paths (its state folder, the helper's copy, the PowerShell it starts) now come from Windows too, not from environment variables the user can set. ProgramData, where the kill switch keeps its state, is read as Windows stores it (`%SystemDrive%\ProgramData`), with the drive taken from the Windows folder: the usual lookup fills it in from the environment, so an elevated run could have been pointed at a folder the user chose. In a service's image path, any `%name%` (not only `%SystemRoot%`) is read the way the service manager reads it, so an elevated `Doctor` names the right program. An elevated run ignores the leak test's test hook (`AIRTIGHT_SELFTEST_FORCE`) if it comes from the user's environment. When a later run clears out old run folders, it skips a junction before reading anything inside it. The launcher's own messages (a refused folder, a run that stopped early, a script that was not the checked one) are in the app's language.
- **The app's window no longer flashes white in dark mode.** It opens with the page's own background for the system theme, and follows the theme when it changes.
- **Light mode: small text meets WCAG AA everywhere.** In the app and on the website, the grey, green and red text colours are a shade darker (from as low as 3.9:1 to at least 4.6:1). Small amber text (and the audit's grade letter) uses a darker amber; amber borders and lines are unchanged. The diagrams use the same colours, and the UI tests now check every text in light mode too.

中文说明：

- **Windows：收尾 2.2.0 审查时留下的几处。** 应用自己用到的 Windows 路径（状态文件夹、助手的副本、它启动的 PowerShell）也改为向 Windows 询问，不再读用户能改的环境变量。kill switch 存放状态的 ProgramData 按 Windows 保存的原始值（`%SystemDrive%\ProgramData`）读取，盘符取自 Windows 文件夹：常规的查询方式会用环境变量来填，提权运行就可能被引到用户指定的文件夹。服务路径里的 `%变量%`（不只是 `%SystemRoot%`）按服务管理器的方式解析，提权的 `Doctor` 能认出正确的程序。提权运行会忽略来自用户环境的泄漏测试开关（`AIRTIGHT_SELFTEST_FORCE`）。之后的运行清理旧的运行文件夹时，遇到联接点（junction）会直接跳过，不读取里面的任何内容。启动器自己的提示（文件夹被拒绝、运行提前停止、脚本不是校验过的那份）改为跟随应用的语言。
- **深色模式下打开应用窗口不再闪白。** 窗口一打开就用页面本身的背景色，系统切换主题时也会跟着变。
- **浅色模式：小号文字全部达到 WCAG AA。** 应用和网站上的灰色、绿色、红色文字都加深了一点（对比度最低从 3.9:1 提高到至少 4.6:1）；小号琥珀色文字（以及配置体检的评级字母）改用更深的琥珀色，琥珀色的边框和线条不变。示意图也用同一套颜色，界面测试现在也会检查浅色模式下的每一处文字。

## [2.2.0]

- **Security, Windows: nothing elevated writes into the user's folder, and the system folders come from Windows.** The elevated run wrote what the script prints to `output.txt` in the app's folder, which its user can write, so a link put in its place could send an administrator's write anywhere. The output now goes in a new file in that run's folder under `Program Files\Airtight Kill Switch\run`, which only SYSTEM, Administrators and the user who asked may read; the app reads it from there, and a later run removes it after ten minutes. The kill switch script also took `ProgramData` and `SystemRoot` from the environment, which the user's `HKCU\Environment` can set for an elevated run too: its state folder and the `powershell.exe` and `cmd.exe` its SYSTEM tasks run now come from Windows, as does the `powershell.exe` the app asks to elevate. The elevated run loads PowerShell modules only from Windows PowerShell's own folders, not from the user's Documents or a path the user's environment adds. A cancelled administrator prompt is now recognised in any language (on Chinese Windows it showed as done), and any other failure to start says why.
- **Windows: the app installed from the MSI could no longer be started after `InstallGuard` or `InstallHelper`.** The MSI installs the app into `C:\Program Files\Airtight`, the same folder where the guard and the helper kept their copy of the script, and installing them locked that folder (and the app in it) to administrators. The copy now lives in `C:\Program Files\Airtight Kill Switch\bin`, which standard users may read but not change, so the desktop app can also check it before using the helper. `InstallGuard` / `InstallHelper` move an older copy there, point the other component's tasks at it, and give the app's folder back the permissions it inherits; so does every command that needs administrator rights. The Windows app now uses the helper when it is installed (before, it could not read the copy and asked for administrator rights each time). If the app won't start: run `icacls "C:\Program Files\Airtight" /reset /T` in an administrator PowerShell, or, after updating, open the app once as administrator (right-click, Run as administrator) and press Diagnose. The setup.exe installs into your user folder and was not affected.
- **Security, app: the kill switch script runs as administrator only from a copy that only administrators can change.** The app writes the script to its own folder, which its user can write, and the elevated shell checked the file there and then ran it from there, reading it again (bash even keeps reading a script as it runs it): another program running as the same user could swap the file in between and have its code run as Administrator or root. The elevated shell now reads the file once (on macOS and Linux at most 4 MiB), writes exactly those bytes into a new folder (Windows: `Program Files\Airtight Kill Switch\run\<GUID>`, a folder of its own, where every level must belong to SYSTEM or Administrators, let nobody else write (TrustedInstaller aside) and not be a junction, or nothing runs and nothing is deleted; macOS and Linux: a root-only `mktemp -d` in `/tmp`), checks that copy's SHA-256 against the script in the app, runs the copy and deletes it afterwards. For you nothing changes: the same single password prompt, the same output and exit codes, and a small temporary copy that is deleted when the command ends (on Windows, one left by a run that was killed is deleted a day later). The umask for that folder is set for it alone, so the script's state files keep their usual modes. The helper and the guard already ran their own administrator-only copy and are unchanged. CI runs it for real on Windows as administrator (also through the app itself, and with planted folders that must be refused) and on Linux, including a script swapped back and forth while it is read and one that changes itself as it runs; macOS is covered by tests of the command text only.
- **A dark theme that follows the system, in the app and on the website.** The generator, the config audit, the leak check and the app's Protect page switch to a dark palette when the browser or the app's web view reports the system set to dark, and back when it doesn't; there is no switch to set. On Linux the app's window (WebKitGTK) follows GNOME's dark style only on newer WebKitGTK builds with desktop portal support; elsewhere it stays light. The real app window is tested in the light theme only. Native controls and scrollbars follow too. Every text keeps WCAG AA contrast in the dark theme, and the QR code for the iPhone stays black on white with a white quiet zone so a camera still reads it. CI renders every page in both themes in Chromium and WebKit, checks each piece of text shown against what is behind it, and keeps screenshots of both.
- **App on Windows: a card for background programs that run as SYSTEM.** Under the kill switch on the Protect page, it lists the third-party LocalSystem services `Doctor` finds, each with a box: tick the ones to block and press Apply, which sets `block-services` with one password prompt. A proxy client's own service is left unticked with a warning, a service with no service SID can't be ticked and the card gives the `sc.exe sidtype` line that fixes it, and the kill switch card says how many can still connect directly. Microsoft Defender's own services are listed but not counted, here and in `Doctor` (only by name, Defender's own signed program in Defender's folder, no arguments); anything else signed by Microsoft is counted, with a label. It also says when the installed guard runs a different copy of the script and reinstalls it in one click. The list comes from the script's new `Services` command, which prints JSON and is the one command that runs without administrator rights (the script now checks for them itself instead of `#Requires -RunAsAdministrator`). Windows only.
- **Windows kill switch: `InstallGuard` and `InstallHelper` install only the script that was checked.** They read the script once and install exactly those bytes, only when their SHA-256 is the one checked before the run (the app passes the hash it checked; from the command line, the hash taken when the script started), then check the installed copy again. They refuse when that hash could not be read, and nothing is installed when the script changed on disk in between, as it could in the app's folder, which its user can write.

中文说明：

- **安全，Windows：提权运行不再往用户的文件夹里写东西，系统文件夹的位置也改为向 Windows 询问**：提权运行原来把脚本输出写进应用文件夹里的 `output.txt`，这个文件夹用户可写，换成一个链接就能让管理员的写入落到任何地方。现在输出写进本次运行在 `Program Files\Airtight Kill Switch\run` 下的新文件夹里的一个新文件，只有 SYSTEM、Administrators 和发起运行的用户能读；应用从那里读取，之后的运行会在十分钟后删除它。kill switch 脚本原来还从环境变量里取 `ProgramData` 和 `SystemRoot`，而用户的 `HKCU\Environment` 对提权运行同样有效：脚本的状态文件夹、SYSTEM 计划任务运行的 `powershell.exe` 和 `cmd.exe`，以及应用请求提权的 `powershell.exe`，现在都向 Windows 询问。提权运行只从 Windows PowerShell 自己的文件夹加载模块，不再从用户的「文档」或用户环境变量添加的路径加载。取消管理员确认窗口现在在任何语言下都能识别（中文 Windows 上原来会显示为已完成），其他原因导致没能启动时也会说明原因。
- **Windows：用 MSI 安装的应用，在执行 `InstallGuard` 或 `InstallHelper` 之后打不开了**：MSI 把应用装在 `C:\Program Files\Airtight`，守护和助手的脚本副本也放在同一个文件夹，安装它们时会把这个文件夹（连同里面的应用）锁成只有管理员能访问。副本现在放在 `C:\Program Files\Airtight Kill Switch\bin`，普通用户可以读、不能改，桌面应用在使用助手前也能核对它（以前读不到副本，每次都要管理员权限；现在装了助手就会用上）。`InstallGuard` / `InstallHelper` 会把旧副本搬过去、让另一个组件的计划任务也指向它，并恢复应用文件夹继承的权限；每个需要管理员权限的命令也会这样做。如果应用打不开：在管理员 PowerShell 中执行 `icacls "C:\Program Files\Airtight" /reset /T`；或者更新后右键「以管理员身份运行」打开一次，点「诊断」。setup.exe 安装在你的用户目录里，不受影响。
- **安全，应用：kill switch 脚本只从仅管理员能改的副本以管理员身份运行**：应用把脚本写进自己的文件夹，这个文件夹它的用户可以写；提权后的 shell 先在那里校验文件，再从那里运行，等于把文件又读了一遍（bash 运行脚本时还会边跑边读），同一用户下的其他程序可以趁这个间隙换掉文件，让自己的代码以管理员或 root 身份运行。现在提权后的 shell 只读一次文件（macOS 和 Linux 上最多 4 MiB），把读到的内容原样写进一个新建的文件夹（Windows：`Program Files\Airtight Kill Switch\run\<GUID>`，一个专用的文件夹，每一层都必须属于 SYSTEM 或 Administrators、除 TrustedInstaller 外不让其他人写、也不是联接点（junction），否则什么都不运行、什么都不删除；macOS 和 Linux：`/tmp` 下只有 root 能进的 `mktemp -d`），用应用里的脚本核对这份副本的 SHA-256，运行这份副本，结束后删除。对你来说没有变化：同样只输一次密码，输出和退出码不变，只多一份临时副本，命令结束就删除（Windows 上被强行中止的运行留下的副本，一天后删除）。这个文件夹的 umask 只对它自己生效，脚本的状态文件权限照旧。助手和守护本来就运行自己那份只有管理员能改的副本，没有变化。CI 在 Windows 上以管理员身份（也经由应用本身，并放置必须被拒绝的文件夹）和在 Linux 上实际运行它，包括读取时脚本被来回替换、运行时脚本改动自身；macOS 只测试了命令文本。
- **深色主题，跟随系统，应用和网站都有**：浏览器或应用的网页视图报告系统为深色时，配置生成器、配置体检、泄漏检测和应用的「保护与自检」页都会换成深色配色，改回浅色时也跟着变；不需要另外设置。在 Linux 上，应用窗口（WebKitGTK）只有在较新、支持桌面门户（portal）的 WebKitGTK 版本上才会跟随 GNOME 的深色样式，其他情况下保持浅色。真实应用窗口只在浅色主题下测试。原生控件和滚动条也一起变深。深色下所有文字都符合 WCAG AA 对比度；给 iPhone 扫描的二维码仍是白底黑码，外围留出白色静区，相机照样能识别。CI 在 Chromium 和 WebKit 中分别以两种主题渲染每个页面，逐一核对显示出的文字与其背景的对比度，并保存两种主题的截图。
- **Windows 应用：新增「以系统身份运行的后台程序」卡片**：在「保护与自检」页 kill switch 下方，列出 `Doctor` 找到的以 LocalSystem 运行的第三方服务，每个一个勾选框：勾选要拦住的，点「应用」，只输一次密码就写进 `block-services`。代理客户端自己的服务默认不勾并给出提醒；没有服务 SID 的服务不能勾选，卡片给出修复用的 `sc.exe sidtype` 命令；kill switch 卡片会提示还有几个能直接联网。Microsoft Defender 自己的服务会列出但不计入，`Doctor` 也一样（要求服务名、Defender 文件夹里经签名的 Defender 程序、不带参数全部符合）；其他由 Microsoft 签名的服务照常计入，并加以标注。已安装的守护运行的脚本与本应用不同时也会提示，点一下即可重新安装。列表来自脚本新增的 `Services` 命令，它输出 JSON，是唯一不需要管理员权限的命令（脚本改为自己检查权限，不再用 `#Requires -RunAsAdministrator`）。仅限 Windows。
- **Windows kill switch：`InstallGuard` 和 `InstallHelper` 只安装校验过的脚本**：只读一次脚本，并且只有当这份内容的 SHA-256 与运行前校验的一致时才原样安装（应用传入它校验过的哈希；命令行下用脚本启动时取得的哈希），装好后再核对一次副本。读不到这个哈希时拒绝安装；脚本在此期间被改动（应用的文件夹其用户可写，就可能发生）时什么都不安装。

## [2.1.0]

- **Windows kill switch: `-BlockServices` for services that run as SYSTEM.** The main block rule lets SYSTEM through so a core in service mode keeps DIRECT, and that let every LocalSystem service through too, so a third-party one could connect straight out while the core or the TUN was down. `Up -BlockServices NAME[,NAME]`, or the policy key `block-services` for the desktop app and the helper, gives each named service its own block rule, matched by its service SID; the core and other SYSTEM processes are unchanged. `Doctor` lists third-party LocalSystem services and says which a rule can match. If you have the guard or the helper installed, run `InstallGuard` / `InstallHelper` again once after updating Airtight: an older installed copy would rebuild these rules without their service filter (they then block all of SYSTEM) and ignore `block-services`; `Up` warns while the copy differs. Tested on a real firewall in CI. Reported in #1, thanks to @SouleRed.

中文说明：

- **Windows kill switch：新增 `-BlockServices`，拦截以 SYSTEM 运行的服务**：主拦截规则放行 SYSTEM，好让服务模式的内核能直连，但这也放行了所有以 LocalSystem 运行的服务，第三方服务在内核或 TUN 停掉时可以直接连出去。`Up -BlockServices 服务名[,服务名]`，或桌面应用和助手用的策略键 `block-services`，给每个列出的服务加一条自己的拦截规则，按服务 SID 匹配；内核和其他 SYSTEM 进程不受影响。`Doctor` 会列出以 LocalSystem 运行的第三方服务，并说明规则能匹配哪些。装了守护或助手的用户，更新 Airtight 后请重新执行一次 `InstallGuard` / `InstallHelper`：旧的已安装副本重建这些规则时会丢掉服务筛选条件（规则会变成封锁全部 SYSTEM），也会忽略 `block-services`；副本不一致时 `Up` 会提示。CI 在真实防火墙上测试过。问题由 #1 报告，感谢 @SouleRed。

## [2.0.0]

- **App: start at login and keep running in the tray (optional).** A box on the Protect page, off by default. On: the app starts at login with no window, a tray icon opens it or quits, and closing the window hides it, so the leak notification arrives without the window open. The login entry is the only record of the choice, so the box always shows what the system will do, and it is always your own user's (the Windows check caught the first version writing a machine-wide entry, for every user, whenever the app ran as administrator). CI flips it in the real app on Linux and Windows and checks the login entry appears with `--background` and goes again, and the notification check now starts the app the way the login entry does. The app now remembers the page's language, so a notification sent after a start at login is in it (CI checks the Chinese one after the Chinese page).
- **App: a system notification when the guard's leak test finds a way out.** While the app is open it looks at the guard's last automatic leak test every 10 s and shows one system notification for each new result with anything out, in the page's language (English and Chinese both until the page has said). Sent from the app's own code only (Tauri's official notification plugin); the page gets no notification permission. CI's `app-window` job runs the real app against a stand-in notification service and checks it sends exactly one.
- **Guard: a leak test by itself after a network change or a wake.** The guard now runs `selftest` quietly one check after the network changes, the machine wakes or it puts the rules back, and writes the result to `selftest.json`; `status` and the app's Protect page show it, and a leak shows as a warning. Read-only, only while on and not paused. On Windows the guard runs as SYSTEM, which the rules let out on purpose, so the attempts are made by a one-off LOCAL SERVICE task with a fixed script. The drills check both sides on all three systems: nothing out with the rules intact, and the leak reported when a way out is opened that the guard has nothing to put back (another nftables table lending the core's mark, another pf anchor letting port 80 out first, the Windows Firewall turned off). That check found a real bug on Linux and macOS: when the test found a way out, the guard dropped the result instead of writing it (the test's exit 1 ended it early); fixed.
- **Kill switch: `selftest`, a leak test you run on your own machine.** With the switch on, `selftest` (`Selftest` on Windows) tries to connect straight from the network card, around the TUN, and counts what gets out; it changes nothing, skips addresses the switch lets out on purpose, and refuses to run while the switch is off (a successful attempt would show your address). Exit code 0 means nothing got out, 1 means something did. The drills on all three systems run it both ways. In the app, the Protect page has a Leak test button for it while the switch is on, and says in one line how many attempts were blocked and how many got out.
- **Kill switch: only your core's own TUN, other VPNs, trusted networks.** On Linux and macOS, `up` now lets out only the TUN your config turns on (by name on Linux, by its address on macOS), not every TUN-like card; `--any-tun` keeps the old behaviour. `--allow-vpn HOST` (`-AllowVpn` on Windows) lets another VPN reach its server and nothing else. `--trusted-lan` (`-TrustedLan`) opens the LAN only on networks marked with `trust`, told by the router's MAC address; guard switches between the two saved rule sets when the network changes, and never loads a set whose checksum is off. Drills on all three systems.
- **Settings every Up uses, and switches for them in the app.** `policy set KEY VALUE` (`Policy -Key K -Value V` on Windows) keeps trusted-lan, allow-vpn (and on macOS and Linux any-tun, tun) in a root-owned policy file that every up, refresh and boot adds to; a file others can write is ignored. The Protect page has a Networks and other VPNs card for them, with Trust this network and Stop trusting this network, and rebuilds the rules at once when protection is on, in the same run, so a change asks for the password once (`policy … --apply`, `Policy … -Apply`). The helper may trust and forget the current network, never change the policy.
- **Windows kill switch: no gap on Refresh.** Refresh used to remove the old firewall rules before creating the new ones, which left a short moment with no protection. It now creates the new rules first and removes the old ones after.
- **Linux kill switch: no gap on Refresh either.** Refresh deleted the nftables table and then loaded the new one, two separate steps. The swap is now one transaction.
- **Windows kill switch: a turned-off network card no longer stops Up.** A card that was off or had no IP made Up fail with "The specified interface was not found". Such cards are now left out with a warning, and Refresh adds them once they are on.
- **macOS kill switch: loopback stays open.** pf ignores `set skip on lo0` inside an anchor, so with the switch on, apps could not reach the local proxy port (system proxy mode) or the controller API. A pass rule for lo0 fixes it.
- **Config audit: nodes written as domains** are a new high-risk finding (medium when proxy-server-nameserver is encrypted). On a network that fakes DNS answers, a node's domain can resolve to any site, and the kill switch would then let traffic to that site go straight out (the TunnelCrack ServerIP attack).
- **Kill-switch drills on Windows and macOS in CI**, with a real mihomo core running as SYSTEM or root: leak probes for TCP, UDP DNS, STUN and DoT; the core killed 20 times in a row; thousands of connection attempts while Refresh rebuilds the rules; a TunnelVision-style /32 route (CVE-2024-3661). Each run prints its leak bound (rule of three).
- **Config audit: 53 checks, up from 30.** New: subscriptions, rule sets, geo databases and the dashboard downloaded over plain http (anyone on the path can add nodes or DIRECT rules); nodes that skip certificate checks; `mode: direct`; public ranges routed around TUN; apps left out of TUN; IP rules without `no-resolve` that look every domain up locally; domains sent to the system DNS by nameserver-policy; a control API with no or a short secret (any web page can reach it); a shared proxy with no password; a DNS listener open to the network. Shadowrocket: bypass-system, a system fallback DNS, dns-direct-system, public tun-excluded-routes, wide skip-proxy, http rule sets, insecure nodes.
- **One-click fix.** `airtight_audit.py config.yaml --fix fixed.yaml`, and a button on the audit page, writes a copy with every fix that needs no guessing (turning on TUN and fake-ip, encrypted resolvers, MATCH to your proxy group, https downloads, a new controller secret...) and lists what is left for you. On the test library it clears 89% of mihomo findings and all Shadowrocket ones.
- **Audit test library and fuzzing in CI.** 5000 generated leaky and 2500 safe configs per format: every planted leak found, no false positives. 20000 random and mangled configs per run must never crash the audit or the fix (fuzzing found and fixed 26 crashes on odd input).
- **More drills:** core recovery time (median at most 2 s, max at most 5 s, with the switch on), a TunnelCrack LocalNet attack (a network that makes 1.1.1.0/24 look local), and a nightly long run (200 kills, 5 minutes of rebuild races). The Linux drill gets the same chaos, recovery-time, Refresh-race, TunnelVision and LocalNet checks, and every drill prints its leak bound.
- **CI actions pinned to commit hashes**, kept current by Dependabot, which now also watches the app's Rust and npm packages.
- **Desktop app on Windows: commands that ask for the password pass their options correctly.** The app quoted option names such as `-Config`, which PowerShell then takes as plain values, so turning protection on through the password prompt did not get `-Config auto` as an option. Option names now go in unquoted (letters only); everything else stays quoted.
- **Desktop app: strict Content Security Policy.** Scripts only from the app's own files (no `eval`), connections only to the app and the leak check's test services, no plugins or outside framing.
- **Releases ship an SBOM** (`airtight-sbom.cdx.json`, CycloneDX) of the Rust crates and npm packages in the app, covered by the build provenance attestation and `SHA256SUMS`.
- **OpenSSF Scorecard** now grades the repository's supply-chain practices weekly and on each push to main.
- **Guard: the kill switch puts itself back.** `guard-install` (`InstallGuard` on Windows) adds a system service that checks the rules every 5 seconds and re-applies the last set you turned on if they disappear or are changed, from saved state only (no DNS, no new address, so it can only restore or tighten). It never turns protection on by itself, and a Pause ends on time even if the pause process is killed. Drills on all three systems delete, empty and widen the rules behind its back and check that nothing gets out.
- **Helper: on, off and pause without a password prompt** (off by default). `helper-install --user NAME` (`InstallHelper -User NAME`) lets one user run a short fixed list of commands as root (sudoers on macOS and Linux, SYSTEM tasks on Windows), with no arguments and no network port. The app uses it only when the installed copy matches its own script byte for byte. Drills check that the user can run those commands and nothing else, and that other users get nothing.
- **Signed in-app updates** (once the updater key is set up for releases). The app checks GitHub Releases and installs a new version only when its minisign signature matches the public key built into the app; a changed file, a file signed with another key or a cut-short download is refused (tested). Without the key the app is built exactly as before.
- **Hardened scripts under sudo:** the macOS and Linux scripts now start with `/bin/bash` and a fixed PATH, so the caller's environment cannot choose the tools they run as root.

中文说明：

- **应用：可选开机自启并常驻托盘**：保护页加了一个开关，默认关闭。打开后应用开机启动但不弹窗口，托盘图标可以打开或退出，关窗口只是隐藏，不开窗口也能收到漏出通知。是否开启只记在系统的开机启动项里，所以开关显示的永远是系统实际会做的；启动项只属于当前用户（Windows 检查发现第一版在应用以管理员身份运行时会写成全机器、所有用户都生效的启动项，已改掉）。CI 在 Linux 和 Windows 的真实应用里拨动它，确认开机启动项带 `--background` 出现、关掉后消失；通知检查也改成按开机启动的方式启动应用。应用现在会记住页面语言，开机后台启动时发的通知也用这种语言（CI 在中文页面之后检查通知是中文）。
- **应用：守护实测发现漏出时弹系统通知**：应用开着时每 10 秒看一次守护最近的自动实测，每个有漏出的新结果弹一次系统通知，语言跟页面一致（页面还没告知前中英文都显示）。只由应用自己的代码发送（Tauri 官方通知插件），页面没有通知权限。CI 的 `app-window` 用一个替身通知服务跑真实应用，确认恰好发出一次。
- **守护在换网络、唤醒后自己实测**：网络变了、电脑唤醒、或守护刚恢复规则后，它等一次检查再悄悄跑一遍 `selftest`，结果写进 `selftest.json`；`status` 和应用的防护页会显示，有漏出就显示为警告。只读，只在开启且未暂停时运行。Windows 上守护以 SYSTEM 运行，而规则有意放行 SYSTEM，所以改由一个脚本固定的一次性 LOCAL SERVICE 任务去连。三个系统的演练都两头验证：规则完好时 0 漏出；故意放开一条守护无从恢复的路（另一张 nftables 表借用内核的标记、另一个 pf 锚点先放行 80 端口、关掉 Windows 防火墙）时，自动实测会报出漏出。这一验证在 Linux 和 macOS 上抓到一个真问题：实测发现漏出时，守护反而把结果丢了没写（实测以 1 退出，把它提前结束了），已修复。
- **kill switch 新增 `selftest`，在自己电脑上实测是否泄漏**：开启后 `selftest`（Windows 上是 `Selftest`）绕开 TUN、直接从网卡往外连，数一数漏出去几次；不改任何东西，跳过故意放行的地址，kill switch 关着时拒绝运行（连通就会暴露真实地址）。退出码 0 表示没有漏出，1 表示有漏出。三个系统的演练都会开着、关着各跑一遍。应用的保护页在 kill switch 开启时有「实测泄漏」按钮，用一句话告诉你拦住了几次、漏出去几次。
- **Windows kill switch 刷新不再有空窗**：以前 Refresh 先删旧防火墙规则再建新规则，中间有一小段时间完全不设防；现在先建新规则，再删旧规则。
- **Linux kill switch 刷新同样不再有空窗**：以前 Refresh 先删除 nftables 表再载入新表，分两步完成；现在在同一个事务里一次替换。
- **Windows：停用的网卡不再导致开启失败**：以前有网卡停用或没有 IP 时，Up 会报“找不到指定的接口”；现在会跳过这类网卡并给出提示，启用后执行 Refresh 即可纳入。
- **macOS：本机回环不再被挡**：pf 在 anchor 里会忽略 `set skip on lo0`，开启 kill switch 后应用连不上本机代理端口（系统代理模式）和控制接口；现在为 lo0 单独加了放行规则。
- **配置体检新增“节点写成域名”**：高风险（proxy-server-nameserver 已加密时为中风险）。在会伪造 DNS 的网络上，节点域名可以被解析成任意网站的地址，kill switch 随后会放行到该网站的直连（TunnelCrack 的 ServerIP 攻击）。
- **CI 新增 Windows 和 macOS 的 kill switch 实战演练**：真实 mihomo 内核以 SYSTEM / root 运行；探测 TCP、UDP DNS、STUN、DoT 泄漏；连续杀内核 20 次；在 Refresh 反复重建规则时发起数千次连接；模拟 TunnelVision 的 /32 恶意路由（CVE-2024-3661）。每次运行都会给出泄漏概率上界（三分之规则）。
- **配置体检从 30 项增加到 53 项**：新增订阅、规则集、地理数据库和控制面板用明文 http 下载（链路上的人可以塞进节点或 DIRECT 规则）；节点不校验证书；`mode: direct`；公网地址段绕过 TUN；程序被排除在 TUN 外；IP 规则没有 `no-resolve`，导致每个域名都在本地查询；nameserver-policy 把域名交给系统 DNS；控制接口没有密钥或密钥太短（任意网页都能访问它）；共享代理没有密码；DNS 对整个网络开放。Shadowrocket：bypass-system、备用 DNS 为系统、dns-direct-system、tun-excluded-routes 含公网段、skip-proxy 过宽、http 规则集、不校验证书的节点。
- **一键修复**：`airtight_audit.py config.yaml --fix fixed.yaml` 或体检页上的按钮，会写出一份副本，自动应用所有不需要猜测意图的修复（开启 TUN 和 fake-ip、改用加密解析、MATCH 指向代理组、下载改 https、生成新的控制接口密钥等），并列出需要你处理的项。在测试样本库上，它能修好 89% 的 mihomo 问题和全部 Shadowrocket 问题。
- **体检样本库和模糊测试进入 CI**：每种格式各生成 5000 份泄漏配置和 2500 份安全配置，植入的泄漏全部检出，零误报；每次运行用 20000 份随机和损坏的配置测试，体检和修复都不能崩溃（模糊测试查出并修好了 26 处遇到异常输入就崩溃的地方）。
- **更多演练**：内核恢复时间（kill switch 开启时，中位数不超过 2 秒，最长不超过 5 秒）、TunnelCrack 的 LocalNet 攻击（网络把 1.1.1.0/24 伪装成局域网）、每晚一次的长时间演练（杀内核 200 次，规则重建竞争 5 分钟）。Linux 演练也加上了同样的故障、恢复时间、Refresh 竞争、TunnelVision 和 LocalNet 检查，每个演练都会给出泄漏概率上界。
- **CI 依赖固定到提交哈希**，由 Dependabot 每周更新；它现在也负责应用的 Rust 和 npm 依赖。
- **Windows 桌面应用：需要输密码的命令能正确传递参数**：应用以前把 `-Config` 这类参数名也加了引号，PowerShell 会把它当成普通值，所以通过密码对话框开启保护时，`-Config auto` 没有作为参数传进去。现在参数名（只含字母）不加引号，其余仍然加引号。
- **桌面应用启用严格的 CSP**：脚本只能来自应用自带的文件（禁用 `eval`），只能连接应用自身和泄漏检测所用的测试服务，不能加载插件或被外部页面嵌入。
- **发布附带 SBOM**（`airtight-sbom.cdx.json`，CycloneDX 格式），列出应用所含的 Rust crate 和 npm 包，同样有构建来源证明和 `SHA256SUMS`。
- **新增 OpenSSF Scorecard**：每周及每次推送到 main 时为仓库的供应链做法打分。
- **kill switch：只放行内核自己的 TUN、与其他 VPN 共存、可信网络**：Linux 和 macOS 上，`up` 只放行配置里开启的那个 TUN（Linux 按名称，macOS 按地址），不再放行所有像 TUN 的网卡；`--any-tun` 保留旧行为。`--allow-vpn 主机`（Windows 为 `-AllowVpn`）只让另一个 VPN 连上它的服务器。`--trusted-lan`（`-TrustedLan`）只在用 `trust` 标记过的网络上放行局域网，网络按路由器 MAC 地址识别；换网络时守护在两套保存的规则之间切换，校验和不符的规则绝不加载。三个系统都有演练。
- **每次开启都会用的设置，以及应用里的开关**：`policy set 键 值`（Windows 为 `Policy -Key 键 -Value 值`）把 trusted-lan、allow-vpn（macOS 和 Linux 还有 any-tun、tun）存进属于 root 的策略文件，每次 up、refresh 和开机都会带上；其他人可写的文件会被忽略。保护页新增「网络与其他 VPN」卡片，带「信任当前网络」「不再信任当前网络」按钮，保护开着时修改会在同一次运行里立即重建规则，所以改一次设置只输一次密码（`policy … --apply`、`Policy … -Apply`）。助手可以信任或取消信任当前网络，但不能修改策略。
- **守护：kill switch 被改动后自动恢复**：`guard-install`（Windows 为 `InstallGuard`）安装一个系统服务，每 5 秒检查一次规则；规则消失或被改动时，用你上次开启的那套规则重新加固，只用保存下来的内容（不做 DNS 查询、不加新地址，只会恢复或收紧）。它不会自行开启防护；Pause 的进程即使被结束，也会按时恢复。三个系统的演练都会在它背后删除、清空、放宽规则，并检查没有流量漏出。
- **助手：开启、关闭、暂停不再输入密码**（默认关闭）：`helper-install --user 用户名`（Windows 为 `InstallHelper -User 用户名`）只允许一个用户以 root 执行一小组固定命令（macOS、Linux 用 sudoers，Windows 用 SYSTEM 计划任务），不接受参数，不开网络端口。应用只在已安装的副本与自身脚本逐字节一致时才使用它。演练检查这个用户只能执行这些命令，其他用户什么都不能执行。
- **应用内签名更新**（为发布配置好更新密钥后生效）：应用从 GitHub Releases 检查新版本，只有 minisign 签名与应用内置的公钥一致时才会安装；被改过的文件、用其他密钥签名的文件、下载不完整的文件都会被拒绝（有测试）。没有配置密钥时，应用的构建与以前完全相同。
- **sudo 下运行更安全**：macOS 和 Linux 脚本改为以 `/bin/bash` 启动并固定 PATH，调用者的环境无法决定脚本以 root 运行的工具。

## [1.0.0]

The first stable release. Everything from the 0.5.0 betas, now considered ready for daily use.

- **Desktop app** for Windows, macOS and Linux: the config generator, the config audit and the leak check in one window, offline. One-click import into FlClash, Clash Verge Rev and Clash Party; a QR code sends the Shadowrocket config to your iPhone. No server: the config never leaves your computer.
- **Kill switch** for Windows Firewall, macOS pf and Linux nftables: if the proxy core dies, nothing leaves the network card except LAN traffic and your first-hop nodes. Now also from the app's Protect page, with a full self-test (network change, sleep and wake, proxy restart, proxy stopped).
- **Config generator** for seven topologies (direct, chain, relay, multi-landing, double chain, overseas, full tunnel) in three formats: mihomo YAML, mihomo JS override script, Shadowrocket.
- **Config audit** that grades any mihomo / Clash or Shadowrocket config A to F and gives the fix for each leak risk.
- **Leak checker** in the browser and as a script: DNS resolver, WebRTC and UDP exit, IPv6, single exit, expected exit, kill switch. Three verdicts: sealed, leaking, not proven.
- **Tested end to end in CI** with a real mihomo core, TUN and nftables, including an ISP DNS server, a DoT server and STUN servers that log every visitor.
- **Verifiable downloads**: every file ships with `SHA256SUMS` and a build provenance attestation.

Upgrading from 0.5.0-beta.2: nothing to change. Configs generated by earlier versions keep working.

中文说明：

第一个正式版，包含 0.5.0 两个测试版的全部内容，可以日常使用。

- **桌面应用**（Windows、macOS、Linux）：生成器、配置体检、泄漏检测在一个窗口里，离线可用；一键导入 FlClash、Clash Verge Rev、Clash Party，扫码把 Shadowrocket 配置发到 iPhone；没有服务器，配置不离开你的电脑。
- **Kill switch**（Windows 防火墙、macOS pf、Linux nftables）：代理内核挂掉时，网卡只放行局域网和第一跳节点。应用里的保护页可以直接开关，并带完整自检（切换网络、休眠唤醒、重启代理、代理停止）。
- **配置生成器**：七种拓扑（直连、链式、中转、多落地、多层链、海外、全局出境），三种格式（mihomo YAML、mihomo 覆写脚本、Shadowrocket）。
- **配置体检**：给任意 mihomo / Clash / Shadowrocket 配置打 A 到 F 的分，并逐条给出修法。
- **泄漏检测**（网页版和脚本版）：DNS 解析器、WebRTC 与 UDP 出口、IPv6、单一出口、预期出口、kill switch；结论分为密封、有泄漏、证据不足。
- **CI 端到端测试**：真实的 mihomo 内核、TUN 和 nftables，加上会记录每个访客的运营商 DNS、DoT 和 STUN 服务器。
- **可验证的下载**：每个文件都附带 `SHA256SUMS` 和构建来源证明。

从 0.5.0-beta.2 升级：不需要改任何东西，旧版本生成的配置照常可用。

## [0.5.0]

A desktop app, a config audit, and DNS and WebRTC leaks proven closed.

- **Desktop app** for Windows, macOS and Linux (`app/`). The generator, the config audit and the leak check in one window, working offline.
  - **One-click import** into FlClash, Clash Verge Rev and Clash Party. The proxy app gets the config from this computer (127.0.0.1); there is no server, and your subscription link and landing password stay on the machine.
  - **Send to iPhone**: a QR code hands the Shadowrocket config to a phone on the same Wi-Fi, on a one-time link that stops after five minutes.
  - **Protect page**: turn the kill switch on, off or pause it without a terminal, after a confirmation that says what will change and how to undo it. The built-in scripts are checked by SHA-256 before they run as administrator. A **full self-test** runs the leak checks after a network change, sleep and wake, a proxy restart, and in a failure drill with the proxy stopped, and ends sealed, leaking or not proven.
  - **One-line install** for Windows, macOS and Linux (`app/install.ps1`, `app/install.sh`): checks the download against `SHA256SUMS`, and the unsigned app starts without a system warning.
- **Config audit** ([web](https://areswei.github.io/airtight/audit/), `check/airtight_audit.py`): lists the leak risks in any mihomo / Clash or Shadowrocket config, with the fix for each, and grades it A to F.
- **Leak checks**
  - New web checks: WebRTC local addresses (a public address read straight off the network card), and whether the browser's time zone and language match the exit.
  - The script ends with a three-state verdict: sealed, leaking, or not proven.
  - The DNS check works again (bash.ws changed its test IDs), is cross-checked with Mullvad in the script, and shows a notice when resolvers are away from the exit.
- **End-to-end test**: the ISP's DNS, DoT and STUN servers in the test internet prove that DNS and WebRTC/UDP don't leak, with the core running and after it is killed.
- **Releases** are built by CI from the tag, with `SHA256SUMS` and a build provenance attestation for every file.

中文说明：

- **桌面应用**（Windows、macOS、Linux）：生成器、配置体检和泄漏检测集成在一个窗口里，可离线使用。
  - **一键导入** FlClash、Clash Verge Rev 和 Clash Party：客户端从本机（127.0.0.1）获取配置，没有服务器，订阅链接和落地密码不离开这台电脑。
  - **发送到 iPhone**：扫二维码把 Shadowrocket 配置交给同一 Wi-Fi 下的手机，链接五分钟后失效。
  - **保护与自检页面**：不用终端即可开启、关闭、暂停 kill switch，开启前会说明影响和恢复方法；内置脚本以管理员身份运行前先核对 SHA-256。**完整自检**在切换网络、休眠唤醒、重启代理之后，以及代理停止的故障演练中各测一遍，结论为已确立、已违反或证据不足。
  - **一行命令安装**（`app/install.ps1`、`app/install.sh`）：下载后先比对 `SHA256SUMS`，未签名的应用也不会弹系统警告。
- **配置体检**（[网页](https://areswei.github.io/airtight/audit/?lang=zh)、`check/airtight_audit.py`）：列出任何 mihomo / Clash 或 Shadowrocket 配置的泄漏风险和修法，并给出 A 到 F 的评级。
- **泄漏检测**：新增 WebRTC 本机地址检测和时区语言一致性检测；命令行结论分为密封、有泄漏、证据不足三种；修复 DNS 检测，命令行版用 Mullvad 交叉验证；解析器不在出口所在地时给出提示。
- **端到端测试**：加入运营商 DNS、DoT 和 STUN 服务器，证明内核运行时和被杀后 DNS 与 WebRTC/UDP 都不泄漏。
- **发布**由 CI 从标签构建，每个文件都有 `SHA256SUMS` 和构建来源证明。

## [0.4.0]

Config generator in the browser, an end-to-end kill switch test in CI, `front.subscription` for full YAML configs.

## [0.3.0]

Regions (`[region]`), and direct sites that keep working with the kill switch on.
