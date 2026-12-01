# Changelog

Release notes are taken from this file: the section for a version becomes its GitHub release.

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
