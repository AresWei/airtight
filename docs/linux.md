# Linux

**English** | [简体中文](zh-CN/linux.md)

> Distributions with nftables (Debian 11+, Ubuntu 20.04+, Fedora, Arch and others).
> Works on desktops and headless machines (home servers, dev boxes, VPS).

## Recommended setups

| Setup | Core | Airtight config | Kill switch | Notes |
|---|---|---|---|---|
| **Clash Verge Rev** (desktop) | mihomo | Global extend config (Merge) | `--config auto` | TUN needs permission or the service |
| Clash Party / FlClash (desktop) | mihomo (FlClash 0.9.6 and later: Concord) | YAML override / script, applied globally | `--config auto` | Keep the client's DNS override empty (FlClash: [guide](flclash.md)) |
| **Plain mihomo + systemd** (server / advanced) | mihomo | As `config.yaml` | `--config auto` | Most stable; best for headless machines |
| sing-box (command line / systemd) | sing-box | Generated with `-t sing-box --linux` | `--config auto` | `--linux` adds `route.default_mark`, which lets direct sites through the kill switch; `doctor` checks it |

## Three steps

<p align="center"><img src="images/en/how-it-works.svg#gh-light-mode-only" alt="How the kill switch works" width="100%"><img src="images/en/how-it-works-dark.svg#gh-dark-mode-only" alt="How the kill switch works" width="100%"></p>
<p align="center"><sub><b>How it works.</b> Left: the proxy is running, so apps go through the TUN to the core and out via the first-hop node. Right: the core has been killed and the TUN is gone. Without Airtight, apps fall back to the network card and your real IP; with Airtight, the firewall on the card lets nothing out.<br><b>Legend:</b> green = protected path or allowed traffic · red = leak or blocked traffic · dashed grey = a component that has stopped.</sub></p>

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

<p align="center"><img src="images/en/killswitch-commands.svg#gh-light-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"><img src="images/en/killswitch-commands-dark.svg#gh-dark-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"></p>
<p align="center"><sub><b>Kill switch commands.</b> Run the top row once, left to right; the bottom row is for day-to-day use. Bold = Linux / macOS command, grey = the Windows equivalent. Windows firewall rules persist across reboots on their own, so Windows has no install step.</sub></p>

**Test it on your own machine.** With the switch on, `sudo ./killswitch/linux/airtight.sh selftest` tries to open connections straight from your network card, around the TUN, and counts how many get out. It changes nothing. Zero means the switch holds; any connection that gets out is listed. It tries 1.1.1.1 and 1.0.0.1 on port 80 unless you give `--to IP:PORT`, and skips addresses the switch lets out on purpose (your nodes, LAN, bootstrap DNS). With the switch off it refuses to run, because a successful attempt would show your real address.

**The guard tests by itself.** With the guard installed (`guard-install`), after the network changes (another Wi-Fi, a new address or default route), after the machine wakes, and after it puts the rules back, it waits one check (5 s) and runs the same `selftest` quietly. The result goes to `selftest.json` next to `guard.json` (`{"time","why","blocked","out"}`), `status` prints it, and the app shows it; anything that got out is logged as a warning. It runs only while the switch is on and not paused, changes nothing, and `down` clears it.

## What the kill switch lets out

<p align="center"><img src="images/en/killswitch-rules.svg#gh-light-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"><img src="images/en/killswitch-rules-dark.svg#gh-dark-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"></p>
<p align="center"><sub><b>What the kill switch lets out.</b> Rows are kinds of outbound traffic; ✓ green = allowed, ✗ red = blocked. Each column shows the rule or set that does it on that OS, in the names you'll see in <code>status</code> or the firewall UI.</sub></p>

Check the rules at any time with `sudo ./killswitch/linux/airtight.sh status` (it also shows which rules have dropped packets), or `sudo nft list table inet airtight`.

**Sites that go direct** (your own country's sites, or Chinese sites when you are in China) are opened by the proxy core itself. Generated configs set `routing-mark: 6666`, and the kill switch accepts packets with that mark; only privileged processes can set a mark, so ordinary apps stay blocked. If you use your own config, add `routing-mark: 6666`; `doctor` warns when it is missing. `--no-core-direct` turns this off. Landing nodes stay blocked for everyone, the core included.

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

Messages are in English. For Chinese, use a `zh_*` locale or run `sudo AIRTIGHT_LANG=zh ./airtight.sh …`.

| Situation | Command |
|---|---|
| Provider changed node IPs | `sudo ./airtight.sh refresh` |
| Wi-Fi sign-in page | `sudo ./airtight.sh pause 120` |
| Turn it off for now | `sudo ./airtight.sh down` |
| Status and drop counters | `sudo ./airtight.sh status` |
| See blocked connections | `journalctl -k \| grep airtight-` |

## Only your core's TUN, other VPNs, trusted networks

**Only the core's own TUN is let out.** When your config turns TUN on, `up` reads it and lets out only that one TUN (by its name), so another VPN or a stray TUN card can't carry traffic around your proxy. If the config has no `tun:` section, any TUN name is accepted, as before, and `up` says so. `--tun NAME` adds a card, `--any-tun` goes back to the old behaviour.

**Another VPN alongside.** `--allow-vpn HOST` (repeat for more) lets that VPN reach its server; add `--tun NAME` for its own card. Everything else stays blocked, and a landing node stays blocked even if you name it.

**The LAN only at home.** With `--trusted-lan` the LAN (printers, NAS, the router's page) is open only on networks you marked; a network is told by its router's MAC address. Elsewhere, in a café or a hotel, the LAN is closed too. Guard switches between the two when you change networks, using only the two rule sets saved at Up.

```bash
sudo ./airtight.sh up --config auto --trusted-lan
sudo ./airtight.sh trust home          # mark this network; untrust removes it, networks lists them
```

**Settings every Up uses: the policy file.** `policy set KEY VALUE` keeps a setting in `/etc/airtight/policy` (root-owned, readable by everyone), and every `up`, `refresh` and boot adds it to the options you typed. Keys: `trusted-lan on|off`, `any-tun on|off`, `allow-vpn "HOST HOST"`, `tun "NAME NAME"`; `off` or an empty value removes a key, `policy` shows them, `policy reset` removes the file. A policy file that isn't root's, or that others can write, is ignored. The desktop app's switches and the helper use the same file. A change holds from the next `up` or `refresh`; add `--apply` to rebuild the rules at once when the kill switch is on (the desktop app does this, so a change asks for your password once).

```bash
sudo ./airtight.sh policy set trusted-lan on
sudo ./airtight.sh policy set allow-vpn "vpn.example.com"
sudo ./airtight.sh refresh             # apply now when the kill switch is on
```

## Guard and helper (optional)

**Guard: the rules are put back if something changes them.** systemd service `airtight-guard` checks the kill switch every 5 seconds and re-applies the last rules you turned on when they are missing or were changed, by another program, a firewall tool or a typo. It uses only what was saved at Up or Refresh: no DNS lookup, no new address, so it can only restore or tighten, never widen. It never turns the kill switch on by itself: after Down it does nothing. A Pause ends on time even if the pause itself was killed. Its last result is in `/etc/airtight/guard.json`, which the desktop app shows.

```bash
sudo ./airtight.sh guard-install      # remove with sudo ./airtight.sh guard-uninstall
```

**Helper: on, off and pause without a password prompt.** Off by default. a sudoers file, `/etc/sudoers.d/airtight` (checked with `visudo`), lets that one user run `sudo -n /usr/local/sbin/airtight` with exactly `up --config auto`, `up --config auto --no-core-direct`, `down`, `pause 120`, `refresh`, `status`, `guard`, `trust` or `untrust` (this network, with no label or address), nothing else. The desktop app uses it only when the installed copy is byte for byte the script built into the app, and asks for administrator rights as before otherwise. No network port is opened.

```bash
sudo ./airtight.sh helper-install --user "$USER"      # remove with sudo ./airtight.sh helper-uninstall
```

## Getting your connection back

```bash
sudo nft delete table inet airtight
sudo systemctl disable --now airtight-killswitch.service
```
