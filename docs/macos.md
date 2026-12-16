# macOS

**English** | [简体中文](zh-CN/macos.md)

> macOS 12 or later (Intel / Apple silicon). The kill switch works with the bash 3.2 that ships with macOS; nothing to install.
> Client menu names change between versions; follow the function described.

## Recommended clients

| Client | Core | Airtight config | Kill switch | Notes |
|---|---|---|---|---|
| **Clash Verge Rev** | mihomo | Global extend config (Merge) | `--config auto` | Switches system DNS to a public address when TUN starts, which is exactly what TUN hijacking needs |
| Clash Party | mihomo | YAML override, applied globally | `--config auto` | Asks for permission the first time TUN starts |
| FlClash | mihomo (0.9.5 and earlier), Concord (0.9.6 and later) | Override script / imported config | `--config auto` | Keep DNS override entries empty; see the [FlClash guide](flclash.md) |
| Shadowrocket | Shadowrocket | `config/shadowrocket/*.conf` | `--nodes nodes.txt` | Same steps as the [iPhone guide](ios.md) |
| Plain mihomo (launchd) | mihomo | As `config.yaml` | `--config auto` | Advanced |
| sing-box (its app or the command line) | sing-box | Generated with `-t sing-box`, or imported from the [app](app.md) | `--config FILE` (`auto` finds a running command-line core) | Direct sites need the core to run as root |

## Three steps

<p align="center"><img src="images/en/how-it-works.svg#gh-light-mode-only" alt="How the kill switch works" width="100%"><img src="images/en/how-it-works-dark.svg#gh-dark-mode-only" alt="How the kill switch works" width="100%"></p>
<p align="center"><sub><b>How it works.</b> Left: the proxy is running, so apps go through the TUN to the core and out via the first-hop node. Right: the core has been killed and the TUN is gone. Without Airtight, apps fall back to the network card and your real IP; with Airtight, the firewall on the card lets nothing out.<br><b>Legend:</b> green = protected path or allowed traffic · red = leak or blocked traffic · dashed grey = a component that has stopped.</sub></p>

```bash
# 1. Import your topology from config/ into the client and turn on TUN, then:
sudo ./killswitch/macos/airtight.sh detect
sudo ./killswitch/macos/airtight.sh doctor

# 2. Turn on the kill switch and keep it on from boot
sudo ./killswitch/macos/airtight.sh up --config auto
sudo ./killswitch/macos/airtight.sh install

# 3. Check
python3 check/airtight_check.py --kill-cmd "sudo pkill -9 -f verge-mihomo"
```

Rules load as the pf anchor `com.apple/250.Airtight`. **`/etc/pf.conf` is never modified**, so macOS updates won't wipe them.

<p align="center"><img src="images/en/killswitch-commands.svg#gh-light-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"><img src="images/en/killswitch-commands-dark.svg#gh-dark-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"></p>
<p align="center"><sub><b>Kill switch commands.</b> Run the top row once, left to right; the bottom row is for day-to-day use. Bold = Linux / macOS command, grey = the Windows equivalent. Windows firewall rules persist across reboots on their own, so Windows has no install step.</sub></p>

**Test it on your own machine.** With the switch on, `sudo ./killswitch/macos/airtight.sh selftest` tries to open connections straight from your network card, around the TUN, and counts how many get out. It changes nothing. Zero means the switch holds; any connection that gets out is listed. It tries 1.1.1.1 and 1.0.0.1 on port 80 unless you give `--to IP:PORT`, and skips addresses the switch lets out on purpose (your nodes, LAN, bootstrap DNS). With the switch off it refuses to run, because a successful attempt would show your real address.

**The guard tests by itself.** With the guard installed (`guard-install`), after the network changes (another Wi-Fi, a new address or default route), after the machine wakes, and after it puts the rules back, it waits one check (5 s) and runs the same `selftest` quietly. The result goes to `selftest.json` next to `guard.json` (`{"time","why","blocked","out"}`), `status` prints it, and the app shows it; anything that got out is logged as a warning. It runs only while the switch is on and not paused, changes nothing, and `down` clears it.

## What the kill switch lets out

<p align="center"><img src="images/en/killswitch-rules.svg#gh-light-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"><img src="images/en/killswitch-rules-dark.svg#gh-dark-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"></p>
<p align="center"><sub><b>What the kill switch lets out.</b> Rows are kinds of outbound traffic; ✓ green = allowed, ✗ red = blocked. Each column shows the rule or set that does it on that OS, in the names you'll see in <code>status</code> or the firewall UI.</sub></p>

Check the rules at any time with `sudo ./killswitch/macos/airtight.sh status`, or `sudo pfctl -a com.apple/250.Airtight -sr`.

**Sites that go direct** (your own country's sites, or Chinese sites when you are in China) are opened by the proxy core itself. pf lets root's connections out, so they keep working when the core runs as root (clients start it through a privileged helper when you turn on TUN); your apps run as your user and stay blocked. `doctor` shows which user the core runs as. `--no-core-direct` blocks root too. Landing nodes stay blocked for everyone, the core included.

## Client settings

### Clash Verge Rev
1. **Settings → TUN Mode**: on, and grant permission.
2. **Profiles → Global Extend Config**: paste the Airtight YAML.
3. When TUN starts on macOS, Verge sets system DNS to a public address. That's intentional: only DNS sent to a public address enters the TUN and gets hijacked. **Don't change it back to your router.**
4. If Settings has a **DNS override** switch that's on, turn it off or match Airtight.

### Clash Party / FlClash
- Turn on TUN and apply the Airtight config as a global override.
- Turn off the client's own DNS takeover (in FlClash: keep **Advanced configuration → DNS** override entries empty), or match Airtight: overseas DoH by default, `respect-rules` on, local DoH only for local domains.
- If the client **doesn't** change system DNS for you, set it to a public address by hand (see the first row below).

## Leak paths specific to macOS

| Leak path | Why | What Airtight does | What you can do |
|---|---|---|---|
| **System DNS points at your router** | Queries to a LAN address follow the LAN route, skip the TUN and reach your ISP | Blocks 53/853 to LAN addresses. Lookups then fail, which turns a silent leak into a visible problem | System Settings → Network → Details → DNS: use a public address such as `1.1.1.1` |
| iCloud Private Relay | Safari traffic exits through Apple's relay, not your proxy | `doctor` reminds you | Apple ID → iCloud → Private Relay: off |
| Limit IP Address Tracking | Some system traffic goes through Apple's relay | — | Turn it off in Wi-Fi details |
| IPv6 automatic | Nodes are mostly IPv4, so IPv6 goes direct | With the kill switch on, only LAN IPv6 is allowed | Set IPv6 to "Link-local only" in network settings |
| Internet Sharing / VM NAT | Traffic shared to other devices | pf `out` rules apply to it too | — |
| Browser secure DNS, WebRTC | Same as Windows | Config blocks DoH hosts and port 853 | Turn off secure DNS; limit WebRTC with an extension |

## Everyday commands

Messages are in English. For Chinese, use a `zh_*` locale or run `sudo AIRTIGHT_LANG=zh ./airtight.sh …`.

| Situation | Command |
|---|---|
| Provider changed node IPs | `sudo ./airtight.sh refresh` |
| Wi-Fi sign-in page | `sudo ./airtight.sh pause 120` |
| Turn it off for now | `sudo ./airtight.sh down` |
| Status | `sudo ./airtight.sh status` |

## Only your core's TUN, other VPNs, trusted networks

**Only the core's own TUN is let out.** When your config turns TUN on, `up` reads it and lets out only that one TUN (by the address mihomo gives it, since utun numbers change), so another VPN or a stray TUN card can't carry traffic around your proxy. If the config has no `tun:` section, any TUN name is accepted, as before, and `up` says so. `--tun NAME` adds a card, `--any-tun` goes back to the old behaviour.

**Another VPN alongside.** `--allow-vpn HOST` (repeat for more) lets that VPN reach its server; add `--tun NAME` for its own card. Everything else stays blocked, and a landing node stays blocked even if you name it.

**The LAN only at home.** With `--trusted-lan` the LAN (printers, NAS, the router's page) is open only on networks you marked; a network is told by its router's MAC address. Elsewhere, in a café or a hotel, the LAN is closed too. Guard switches between the two when you change networks, using only the two rule sets saved at Up.

```bash
sudo ./airtight.sh up --config auto --trusted-lan
sudo ./airtight.sh trust home          # mark this network; untrust removes it, networks lists them
```

**Settings every Up uses: the policy file.** `policy set KEY VALUE` keeps a setting in `/Library/Application Support/Airtight/policy` (root-owned, readable by everyone), and every `up`, `refresh` and boot adds it to the options you typed. Keys: `trusted-lan on|off`, `any-tun on|off`, `allow-vpn "HOST HOST"`, `tun "NAME NAME"`; `off` or an empty value removes a key, `policy` shows them, `policy reset` removes the file. A policy file that isn't root's, or that others can write, is ignored. The desktop app's switches and the helper use the same file. A change holds from the next `up` or `refresh`; add `--apply` to rebuild the rules at once when the kill switch is on (the desktop app does this, so a change asks for your password once).

```bash
sudo ./airtight.sh policy set trusted-lan on
sudo ./airtight.sh policy set allow-vpn "vpn.example.com"
sudo ./airtight.sh refresh             # apply now when the kill switch is on
```

## Guard and helper (optional)

**Guard: the rules are put back if something changes them.** LaunchDaemon `dev.airtight.guard` checks the kill switch every 5 seconds and re-applies the last rules you turned on when they are missing or were changed, by another program, a firewall tool or a typo. It uses only what was saved at Up or Refresh: no DNS lookup, no new address, so it can only restore or tighten, never widen. It never turns the kill switch on by itself: after Down it does nothing. A Pause ends on time even if the pause itself was killed. Its last result is in `/Library/Application Support/Airtight/guard.json`, which the desktop app shows.

```bash
sudo ./airtight.sh guard-install      # remove with sudo ./airtight.sh guard-uninstall
```

**Helper: on, off and pause without a password prompt.** Off by default. a sudoers file, `/etc/sudoers.d/airtight` (checked with `visudo`), lets that one user run the root-owned copy in `/Library/Application Support/Airtight/bin/` with exactly `up --config auto`, `up --config auto --no-core-direct`, `down`, `pause 120`, `refresh`, `status`, `guard`, `trust` or `untrust` (this network, with no label or address), nothing else. The desktop app uses it only when the installed copy is byte for byte the script built into the app, and asks for administrator rights as before otherwise. No network port is opened.

```bash
sudo ./airtight.sh helper-install --user "$USER"      # remove with sudo ./airtight.sh helper-uninstall
```

## Getting your connection back

```bash
sudo pfctl -a com.apple/250.Airtight -F all          # clear Airtight rules
sudo launchctl bootout system /Library/LaunchDaemons/dev.airtight.killswitch.plist   # stop boot protection
```
