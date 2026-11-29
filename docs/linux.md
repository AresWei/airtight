# Linux

**English** | [简体中文](zh-CN/linux.md)

> Distributions with nftables (Debian 11+, Ubuntu 20.04+, Fedora, Arch and others).
> Works on desktops and headless machines (home servers, dev boxes, VPS).

## Recommended setups

| Setup | Core | Airtight config | Kill switch | Notes |
|---|---|---|---|---|
| **Clash Verge Rev** (desktop) | mihomo | Global extend config (Merge) | `--config auto` | TUN needs permission or the service |
| Clash Party / FlClash (desktop) | mihomo | YAML override / script, applied globally | `--config auto` | Keep the client's DNS override empty (FlClash: [guide](flclash.md)) |
| **Plain mihomo + systemd** (server / advanced) | mihomo | As `config.yaml` | `--config auto` | Most stable; best for headless machines |

## Three steps

<p align="center"><img src="images/en/how-it-works.svg" alt="How the kill switch works" width="100%"></p>

```bash
# 1. Import your topology and turn on TUN, then:
sudo ./killswitch/linux/airtight.sh detect
sudo ./killswitch/linux/airtight.sh doctor

# 2. Turn on the kill switch and protect from boot (systemd, before the network starts)
sudo ./killswitch/linux/airtight.sh up --config auto
sudo ./killswitch/linux/airtight.sh install

# 3. Check
sudo python3 check/airtight_check.py --kill-cmd "pkill -9 -f mihomo"
```

## Plain mihomo + systemd (recommended for servers)

```bash
sudo install -d /etc/mihomo
python3 tools/airtight_gen.py profiles/chain.toml -o /etc/mihomo/airtight.yaml
# Add your provider as proxy-providers, or merge its proxies into /etc/mihomo/config.yaml
```

```ini
# /etc/systemd/system/mihomo.service
[Unit]
Description=mihomo
After=network-online.target airtight-killswitch.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

`Restart=always` keeps outages short; the kill switch makes sure nothing leaks while they last.

## Leak paths specific to Linux

| Leak path | Why | What Airtight does | What you can do |
|---|---|---|---|
| **Docker / Podman / libvirt** | Their traffic goes through the **FORWARD** chain, which an OUTPUT-only firewall misses | Covers the FORWARD chain by default (`--no-forward` turns it off; not recommended) | — |
| **System DNS points at your router** | systemd-resolved or NetworkManager sends queries to the gateway over the LAN route, skipping the TUN | Blocks 53/853 to LAN addresses; `doctor` points it out | `resolvectl dns <iface> 1.1.1.1`, or set a public DNS in NetworkManager and ignore automatic DNS |
| systemd-resolved DNS over TLS | Port 853 goes out directly, around the TUN | Port 853 is blocked; `doctor` reminds you | `DNSOverTLS=no` in `resolved.conf` |
| IPv6 | Nodes are mostly IPv4 | Only LAN IPv6 is allowed | `sysctl net.ipv6.conf.all.disable_ipv6=1` |
| ufw / firewalld alongside | Two firewalls make the order of rules easy to misread | Airtight uses its own `inet airtight` table; a packet dropped by any table never leaves | Check the counters with `status` |
| Remote SSH sessions | Fear of locking yourself out | Replies to inbound connections are allowed (`ct direction reply`), so existing and new inbound SSH keep working | On a remote machine, rehearse with `pause 60` before the first `up` |

## Everyday commands

| Situation | Command |
|---|---|
| Provider changed node IPs | `sudo ./airtight.sh refresh` |
| Wi-Fi sign-in page | `sudo ./airtight.sh pause 120` |
| Turn it off for now | `sudo ./airtight.sh down` |
| Status and drop counters | `sudo ./airtight.sh status` |
| See blocked connections | `journalctl -k \| grep airtight-` |

## Getting your connection back

```bash
sudo nft delete table inet airtight
sudo systemctl disable --now airtight-killswitch.service
```
