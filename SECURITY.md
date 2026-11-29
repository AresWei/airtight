# Security policy

**English** | 中文见下方

If you find a way traffic can leave **outside** the proxy while Airtight is active (a DNS query, an IPv6 or UDP path, a gap during start-up or after the core is killed), treat it as a security issue.

Please report it privately through [GitHub security advisories](https://github.com/AresWei/airtight/security/advisories/new) rather than a public issue. Include your OS, proxy client and version, the topology preset, and the output of `airtight.sh doctor` (or `airtight.ps1 Doctor`) and `check/airtight_check.py --json`, with your IP addresses removed.

## 中文

如果发现在 Airtight 生效时仍有流量绕过代理（DNS 查询、IPv6 或 UDP 路径、启动阶段或内核被结束后的空窗），请按安全问题处理：通过 [GitHub 安全通告](https://github.com/AresWei/airtight/security/advisories/new) 私下报告，不要开公开 issue。请附上系统、客户端及版本、所用拓扑，以及 `doctor` 和 `airtight_check.py --json` 的输出，并去掉其中的 IP 地址。
