# Scenarios

**English** | [简体中文](zh-CN/scenarios.md)

Find your situation, then follow the guide for your device: [iPhone](ios.md) · [FlClash](flclash.md) · [Windows](windows.md) · [macOS](macos.md) · [Linux](linux.md).

<p align="center"><img src="images/en/topologies.svg" alt="Five proxy topologies" width="100%"></p>
<p align="center"><sub><b>Topologies.</b> One row per preset. Dark box = your device; teal border = the hop whose IP websites see; the pill on the right is the resulting exit (teal = fixed, amber = may change); dashed arrow = traffic that stays on the provider node.</sub></p>

## At a glance

| Scenario | Topology | Kill switch | Check with | Watch out for |
|---|---|---|---|---|
| Everyday browsing | `direct` | `up --config auto` | `airtight_check.py` | Pin sensitive services; let the rest auto-select |
| AI, e-commerce, account management | `chain` | `up --config auto` | `--expect-exit <landing IP>` | The exit must never change; make sure UDP also goes through the landing |
| Many accounts | `multi-landing` | `up --config auto` | Change `probe_via` per service | One landing per service; don't mix |
| Hide your provider from the residential IP vendor | `double-chain` | `up --config auto` | `--expect-exit <residential IP>` | The middle hop must carry UDP or UDP-over-TCP |
| Fully self-hosted | `relay` | `up --config auto` | `--expect-exit <landing IP>` | Your relay is allowed; the landing is not |
| Developers (Docker / WSL / VMs) | Any | Linux: keep the default (FORWARD covered). Windows: WSL mirrored mode | `doctor` | Containers and VMs are the exits people forget |
| Headless or home server | `chain` or `relay` | `up` + `install` | `--kill-cmd "systemctl kill -s KILL mihomo"` | Run mihomo under systemd; rehearse with `pause` on remote machines |
| Travel and public Wi-Fi | Any | Keep it on | — | Use `pause 120` for sign-in pages; protection returns on its own |
| Games and voice calls | `chain` with a UDP-capable landing, or `direct` | Default | `--only udp` | If the landing can't carry UDP, keep games on the front or direct, not the landing group |
| Office network and internal resources | Any, plus custom DIRECT rules | `--allow-lan-dns` if internal DNS is required | `doctor` | Allowing LAN DNS means the internal DNS server sees your lookups |

## In more detail

### AI, e-commerce and account management: a fixed exit comes first
- Use the `chain` preset. Point `ai`, `payment` and similar services at the landing in `[services]`, and set `[check] probe_via = "ai"`.
- Verify with `python3 check/airtight_check.py --expect-exit <landing IP>`, or the [leak checker](https://raw.githack.com/AresWei/airtight/main/docs/check/index.html) on your phone. Both `exit` and `udp` must pass.
- Use **same-region** backups for landings: `ai = ["🏠 Landing-US-1", "🏠 Landing-US-2"]`. A backup in another country triggers risk checks when it takes over.
- Match your browser's time zone and language to the landing's region. That's consistency at the risk-scoring level, which Airtight doesn't handle.

<p align="center"><img src="images/en/udp-trap.svg" alt="The UDP trap in chain proxies" width="100%"></p>
<p align="center"><sub><b>The UDP trap.</b> Left: socks5 and http landings often can't carry UDP, so QUIC, WebRTC and calls leave from the provider node and the site sees two IPs. Right: Airtight refuses that service's UDP, so the site only ever sees the landing. Green = TCP through the landing; red dashed = UDP.<br><b>Legend:</b> green = protected path or allowed traffic · red = leak or blocked traffic · dashed grey = a component that has stopped.</sub></p>

### Developers: containers and VMs are blind spots
- **Linux**: the kill switch covers the FORWARD chain, so Docker, Podman and libvirt traffic is protected. Don't add `--no-forward`.
- **Windows**: WSL2's default NAT mode can bypass the host firewall. Set `networkingMode=mirrored` in `.wslconfig`.
- **macOS**: Docker Desktop and OrbStack leave through the host, and pf `out` rules cover them.
- Git over SSH (port 22) also goes through the TUN. If you need a direct path to an internal Git server, add a DIRECT rule.

### Headless servers: reliability matters as much as protection
- Run plain mihomo under systemd (`Restart=always`); see the [Linux guide](linux.md#plain-mihomo--systemd-recommended-for-servers).
- After `install`, the kill switch is active before the network starts, so reboots leave no gap.
- Inbound SSH is unaffected. On a remote machine, run `pause 60` once to see protection come back on its own, then run `up`.

### Public Wi-Fi: sign-in pages versus failing closed
- Sign-in pages need a direct connection, which the kill switch blocks. Run `pause 120`, sign in within two minutes, and protection returns when time runs out or on Ctrl-C.
- Don't browse other sites during the pause.

### Games and voice: choosing what to do with UDP
- Residential socks5 landings usually don't carry UDP. Airtight blocks UDP for services that use such a landing, so games and calls on that landing won't connect.
- Two ways out: route games through the front or direct (keep them out of the landing group), or use a UDP-capable landing (your own VPS with ss + `udp-over-tcp`, or vless with xudp) and declare `udp = true`.
