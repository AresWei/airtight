# Security policy

**English** | 中文见下方

If you find a way traffic can leave **outside** the proxy while Airtight is active (a DNS query, an IPv6 or UDP path, a gap during start-up or after the core is killed), treat it as a security issue.

Please report it privately through [GitHub security advisories](https://github.com/AresWei/airtight/security/advisories/new) rather than a public issue. Include your OS, proxy client and version, the topology preset, and the output of `airtight.sh doctor` (or `airtight.ps1 Doctor`) and `check/airtight_check.py --json`, with your IP addresses removed.

## How the code and the downloads are protected

- **Pinned CI actions.** Every GitHub Action in the workflows is pinned to a full commit hash, and Dependabot opens a weekly pull request to move the pins forward.
- **Provenance and checksums.** Every file of a release has a build provenance attestation (check one with `gh attestation verify <file> -R AresWei/airtight`) and is listed in `SHA256SUMS`.
- **SBOM.** Releases after 1.0.0 also include `airtight-sbom.cdx.json`, a CycloneDX list of the Rust crates and npm packages the app is built from (taken from `Cargo.lock` and `package-lock.json`). It is covered by the same attestation and checksums.
- **OpenSSF Scorecard** grades the repository's supply-chain practices every week and on each push to `main`. The findings appear in code scanning and the score is published at [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/AresWei/airtight).
- **Content Security Policy in the desktop app.** Scripts run only from the app's own files (inline scripts only by a hash taken at build time, no `eval`; WebAssembly is allowed for the Python engine). The window can connect only to the app itself, its own commands and the leak check's IP and DNS test services, cannot load plugins, can be framed only by the app's own pages, and posts no forms. Inline styles are still allowed.
- **Signed in-app updates.** When the updater key is set up, every updater file of a release is signed with a minisign key whose private half lives only in the repository's secrets. The app installs an update only when the signature matches the public key built into it.
- **The helper is off by default** and, when on, gives one user a short fixed list of kill switch commands as root (nine on macOS and Linux, eight on Windows; trusting or forgetting the current network is among them, changing the policy file is not), with no arguments and no network port. It runs a root-owned copy of the script that the app checks byte for byte before using it.

## 中文

如果发现在 Airtight 生效时仍有流量绕过代理（DNS 查询、IPv6 或 UDP 路径、启动阶段或内核被结束后的空窗），请按安全问题处理：通过 [GitHub 安全通告](https://github.com/AresWei/airtight/security/advisories/new) 私下报告，不要开公开 issue。请附上系统、客户端及版本、所用拓扑，以及 `doctor` 和 `airtight_check.py --json` 的输出，并去掉其中的 IP 地址。

### 代码与下载文件的防护

- **CI 依赖固定版本**：工作流里的每个 GitHub Action 都固定到完整的提交哈希，由 Dependabot 每周提 PR 更新。
- **来源证明与校验和**：每个发布文件都附带构建来源证明（用 `gh attestation verify <文件> -R AresWei/airtight` 验证），并列在 `SHA256SUMS` 里。
- **SBOM**：1.0.0 之后的版本还会附带 `airtight-sbom.cdx.json`，以 CycloneDX 格式列出应用所用的 Rust crate 和 npm 包（取自 `Cargo.lock` 和 `package-lock.json`），同样有来源证明和校验和。
- **OpenSSF Scorecard**：每周以及每次推送到 `main` 时为仓库的供应链做法打分，结果显示在代码扫描中，分数公开在 [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/AresWei/airtight)。
- **桌面应用的内容安全策略（CSP）**：脚本只能来自应用自带的文件（内联脚本须与构建时算出的哈希一致，禁用 `eval`；为运行 Python 引擎允许 WebAssembly）。窗口只能连接应用自身、应用自己的命令，以及泄漏检测所用的 IP 与 DNS 测试服务；不能加载插件，只能被应用自己的页面嵌入，不提交表单。内联样式仍然允许。
- **应用内更新有签名**：配置更新密钥后，发布中的每个更新文件都用 minisign 密钥签名，私钥只保存在仓库的 Secrets 里；应用只在签名与内置公钥一致时才安装更新。
- **助手默认关闭**：开启后只给一个用户一小组固定的 kill switch 命令（以 root 运行；macOS 和 Linux 九个，Windows 八个；包括信任或取消信任当前网络，不包括修改策略文件），不接受参数，不开网络端口；它运行一份属于 root 的脚本副本，应用使用前会逐字节核对。
