<p align="center"><img src="docs/images/social-preview.png" alt="Airtight: your proxy can crash, your real IP still stays home" width="100%"></p>

# Airtight

**English** | [简体中文](README.zh-CN.md)

<p align="center">
<a href="https://github.com/AresWei/airtight/releases/latest"><img src="https://img.shields.io/github/v/release/AresWei/airtight?color=0E7A6B&label=release" alt="Latest release"></a>
<a href="https://github.com/AresWei/airtight/actions/workflows/ci.yml"><img src="https://github.com/AresWei/airtight/actions/workflows/ci.yml/badge.svg" alt="CI: end-to-end leak tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/AresWei/airtight?color=13283B" alt="MIT license"></a>
</p>

> A leak-proof layer for Clash / mihomo and Shadowrocket setups. No DNS leaks, no exit IP drift, no silent fallback to a direct connection, and no exposure when the proxy process dies.

## Get started in three steps

1. **Install the desktop app** (Windows, macOS, Linux) with one command, or download it from the [releases](https://github.com/AresWei/airtight/releases/latest). The command checks the download against the release's checksums. A browser download is not code-signed, so the system asks once ([what to click](docs/app.md)).

   ```powershell
   irm https://raw.githubusercontent.com/AresWei/airtight/main/app/install.ps1 | iex      # Windows, PowerShell
   ```
   ```bash
   curl -fsSL https://raw.githubusercontent.com/AresWei/airtight/main/app/install.sh | bash   # macOS, Linux
   ```
2. **Make your config and import it.** Answer four questions (where you are, which country sites should see, your landing if you have one, your app), then press **Import**: FlClash, Clash Verge Rev and Clash Party take it in one click, and Shadowrocket on your iPhone gets it from a QR code. Your subscription link stays on your computer.
3. **Turn on protection.** On the **Protect** page, switch the kill switch on and run the leak test. From then on, if the proxy crashes or is closed, no app can reach the internet around it until it is back.

<p align="center"><img src="docs/images/en/app-protect.png#gh-light-mode-only" alt="The desktop app's Protect page: the kill switch on, a leak test with 2 attempts blocked and 0 out, the guard running" width="100%"><img src="docs/images/en/app-protect-dark.png#gh-dark-mode-only" alt="The desktop app's Protect page: the kill switch on, a leak test with 2 attempts blocked and 0 out, the guard running" width="100%"></p>
<p align="center"><sub><b>The Protect page</b>, switched on, right after a leak test (simulated status). Rendered by <code>tools/readme_shots.mjs</code>.</sub></p>

**No install, 30 seconds:** with your proxy on, open the [leak checker](https://areswei.github.io/airtight/check/) (works in Safari on iPhone too). If it says *leaking*, paste your config into the [config audit](https://areswei.github.io/airtight/audit/) to see which line causes it. Both run entirely in your browser.

## Why

Proxy rule sets live inside the client process. When that process crashes or is killed, its TUN routes disappear and your system **quietly falls back to your real connection**. Airtight adds the missing safety net at the operating-system firewall, ships configurations that close the common leak paths, and turns every protection into something you can test.

<p align="center"><img src="docs/images/en/how-it-works.svg#gh-light-mode-only" alt="Traffic with the proxy running versus after the proxy is killed" width="100%"><img src="docs/images/en/how-it-works-dark.svg#gh-dark-mode-only" alt="Traffic with the proxy running versus after the proxy is killed" width="100%"></p>
<p align="center"><sub><b>How it works.</b> Left: the proxy is running, so apps go through the TUN to the core and out via the first-hop node. Right: the core has been killed and the TUN is gone. Without Airtight, apps fall back to the network card and your real IP; with Airtight, the firewall on the card lets nothing out.<br><b>Legend:</b> green = protected path or allowed traffic · red = leak or blocked traffic · dashed grey = a component that has stopped.</sub></p>

| Leak | Usual cause | What Airtight does | Layer |
|---|---|---|---|
| DNS leak | Foreign domains resolved by local DNS; `fallback` queries both sides at once; browsers' built-in DoH/DoT | Overseas DoH as the default upstream, sent through the proxy (`respect-rules`); local DoH only for local domains; no `fallback`; port 853 and common DoH hosts blocked | Config |
| Exit IP drift | `url-test` switching nodes; local DNS answers that don't match the exit; IPv6 going direct | Sensitive services pinned to one exit; fake-ip plus sniffing so the exit resolves; IPv6 off | Config |
| Fallback to direct | `DIRECT` listed inside proxy groups; an empty group (no node matched, or the subscription failed to load) silently becoming DIRECT | No group ever contains `DIRECT`, and every group sets `empty-fallback: REJECT`. If every node fails, requests fail | Config |
| Proxy crashed or killed | TUN routes vanish with the process | Egress allowlist on physical network cards (nftables / pf / Windows Firewall): only LAN and first-hop nodes may leave | **OS** |
| Boot-time gap | The seconds before the proxy starts | systemd / LaunchDaemon / persistent firewall rules active from boot | **OS** |

## Start here

| Your device | Guide | Time |
|---|---|---|
| 📱 **iPhone / iPad** with Shadowrocket | [iPhone guide](docs/ios.md) | 10 min |
| 🪟 **Windows** with FlClash | [FlClash guide](docs/flclash.md) | 10 min |
| 🪟 Windows with Clash Verge Rev, Clash Party, v2rayN | [Windows guide](docs/windows.md) | 10 min |
| 🍎 macOS | [macOS guide](docs/macos.md) | 10 min |
| 🐧 Linux desktop or server | [Linux guide](docs/linux.md) | 15 min |
| 🧭 Not sure which setup fits | [Scenarios](docs/scenarios.md) | — |

More about the app: [desktop app guide](docs/app.md). It also lists, on Windows, the third-party background programs that run as SYSTEM and can still connect directly while the proxy is down, and blocks the ones you tick.

Already have a config, from a provider or written by hand? The [config audit](https://areswei.github.io/airtight/audit/) reads any mihomo / Clash YAML or Shadowrocket `.conf` and lists its leak risks (54 checks), each with the fix. It runs in your browser, or on a computer with `python3 check/airtight_audit.py config.yaml`. Add `--fix fixed.yaml`, or press the fix button on the page, to get a copy with every fix that needs no guessing.

Rather not edit files? The [config generator](https://areswei.github.io/airtight/generate/) asks four questions (where you are, which country sites should see, your landing if you have one, your app) and makes the file in your browser for Shadowrocket, FlClash, Clash Verge Rev, Clash Party or plain mihomo. Your subscription link and landing password stay on your device.

Then confirm the result with the [leak checker](https://areswei.github.io/airtight/check/). It runs in any browser, including Safari on iPhone. It is a single file, [`docs/check/index.html`](docs/check/index.html), published with GitHub Pages; you can also download it and open it locally.

## Where you are matters

<p align="center"><img src="docs/images/en/regions.svg#gh-light-mode-only" alt="Three region setups: default China split, full tunnel from China, and an overseas user with a Japanese exit" width="100%"><img src="docs/images/en/regions-dark.svg#gh-dark-mode-only" alt="Three region setups: default China split, full tunnel from China, and an overseas user with a Japanese exit" width="100%"></p>
<p align="center"><sub><b>Where you are, and what websites see.</b> Each row is one <code>[region]</code> setup. Dark box = you and where you are; teal border = the proxy node and its region; the pill on the right is what websites see; the grey line is the setting that produces it.<br><b>Legend:</b> solid teal = through the proxy · dashed amber = direct, made by the proxy core itself, which the kill switch lets through.</sub></p>

A `[region]` section in the profile says where you are and what should go direct:

| Key | Values | What it does |
|---|---|---|
| `home` | `CN` (default) · `US` `UK` `CA` `AU` `DE` `FR` `JP` `KR` `SG` `HK` `TW` | The country you are in. `CN` resolves node domains with Chinese DoH and recognises Chinese sites with the full `geosite:cn` list. Any other country uses Cloudflare / Quad9 and recognises local sites by country-code domains (for the US also `.gov` `.mil` `.edu`) and by GeoIP |
| `direct` | `home` (default) · `none` | `home` sends your own country's sites direct, so they work as usual. `none` sends everything except the LAN through the proxy, DNS included, so even local sites see the proxy's region |
| `exit` | `HK` `TW` `JP` `SG` `KR` `US` `UK` `DE` `FR` `CA` `AU`, or a list | Keeps the front group on provider nodes from that region (matched by flag, Chinese or English name, or code), so the exit region stays put |
| `direct_rules` | a list of mihomo rules | Extra sites to send direct, such as `"DOMAIN-SUFFIX,chase.com"` for a bank on a global CDN that GeoIP can't place |

Three setups cover most people:
- **In China** (the default, every preset without `[region]`): Chinese sites go direct, everything else through the proxy.
- **[`overseas`](profiles/overseas.toml)**: you live in the US and want another region's content. US sites go direct; everything else goes through Japanese nodes, with DNS answered from Japan. Check with `--expect-exit JP --home US`.
- **[`full-tunnel`](profiles/full-tunnel.toml)**: you are in China, but every site, Chinese ones included, should see your proxy's region rather than China. Check with `--expect-exit US`.

**Direct sites keep working with the kill switch on.** Those connections come from the proxy core itself, and the kill switch lets the core through while still blocking every other program: by the `routing-mark` the generated configs set (Linux), by the core running as root (macOS) or as SYSTEM in the client's service mode (Windows). `doctor` checks this. GeoIP works best for sites that are not on a global CDN; add others with `direct_rules`.

Region pinning fixes the IP and DNS side; time zone, language and account history are separate signals that Airtight does not change.

## Pick a topology

<p align="center"><img src="docs/images/en/topologies.svg#gh-light-mode-only" alt="Five proxy topologies and the exit each one produces" width="100%"><img src="docs/images/en/topologies-dark.svg#gh-dark-mode-only" alt="Five proxy topologies and the exit each one produces" width="100%"></p>
<p align="center"><sub><b>Topologies.</b> One row per preset. Dark box = your device; teal border = the hop whose IP websites see; the pill on the right is the resulting exit (teal = fixed, amber = may change); dashed arrow = traffic that stays on the provider node.</sub></p>

"Provider" below means a commercial proxy subscription (called *airport* / 机场 in Chinese communities). A "landing" is the last hop the website sees, such as a residential IP or your own VPS.

| Preset | Path | Good for | Exit |
|---|---|---|---|
| [`direct`](profiles/direct.toml) | Provider → site | A provider subscription only | Provider node (sensitive services pinned manually) |
| [`chain`](profiles/chain.toml) | Provider → landing → site | Provider plus a residential IP or VPS; AI and account-risk controls | **Landing IP, no matter how the front switches** |
| [`relay`](profiles/relay.toml) | Own relay → landing → site | Fully self-hosted | Landing IP |
| [`multi-landing`](profiles/multi-landing.toml) | Provider → a landing per service | A fixed IP per country for AI, payments, social | Each service's own landing |
| [`double-chain`](profiles/double-chain.toml) | Provider → middle hop → residential | Keeping your provider hidden from the residential IP vendor | Residential IP |
| [`overseas`](profiles/overseas.toml) | Provider (Japan only) → site | Living outside China and wanting another region's content | A Japanese provider IP for every site |
| [`full-tunnel`](profiles/full-tunnel.toml) | Provider (US only) → site, Chinese sites too | In China, but no site should see a China IP | A US provider IP for every site |

Every preset is generated in three formats:

| Client | Format | Folder |
|---|---|---|
| Clash Verge Rev / Clash Party / FlClash (import) | mihomo YAML | [`config/topologies/`](config/topologies/) |
| **FlClash** / Verge (override script, subscription keeps updating) | mihomo JS | [`config/scripts/`](config/scripts/) |
| **Shadowrocket** (iPhone / iPad / Mac) | `.conf` | [`config/shadowrocket/`](config/shadowrocket/) |

sing-box (1.12 or later) can't take nodes from a provider's subscription by itself, so it has no preset file: the generator reads your provider's nodes from its Clash (or sing-box) subscription (`--nodes-from` takes the file or the link; in the web generator and the app, paste it or open the file) and writes them into the config.

These presets use English group names such as `🛫 Front` and `🤖 AI`. The same presets with Chinese group names and comments are in [`config/zh-CN/`](config/zh-CN/) (from [`profiles/zh-CN/`](profiles/zh-CN/)).

Replace `CHANGE_ME` and the example IPs, or copy a profile and generate your own:

```bash
python3 tools/airtight_gen.py profiles/chain.toml -o my.yaml                    # mihomo YAML
python3 tools/airtight_gen.py profiles/chain.toml -t mihomo-js -o my.js         # FlClash / Verge script
python3 tools/airtight_gen.py profiles/chain.toml -t shadowrocket -o my.conf    # Shadowrocket
python3 tools/airtight_gen.py profiles/chain.toml -t sing-box --nodes-from SUB -o my.json   # sing-box (add --linux on Linux)
python3 tools/airtight_gen.py --list-services                                   # services you can route
python3 tools/airtight_gen.py profiles/chain.toml --lang zh -o my.yaml          # Chinese group names and comments
```

Clients differ in what they support. The generator writes only what the target client can enforce and tells you what is missing or must be done by hand in the app (for example, Shadowrocket's proxy chain).

<details>
<summary>Profile format</summary>

```toml
lang = "en"                 # en (default) or zh: language of group names and comments in the output

[region]                    # optional; see "Where you are matters"
home = "US"                 # the country you are in (default CN); its sites go direct
direct = "home"             # home = your country's sites direct / none = everything but the LAN through the proxy
exit = "JP"                 # keep the front group on one region's nodes (or a list, such as ["JP", "SG"])
direct_rules = ["DOMAIN-SUFFIX,chase.com"]   # extra sites to send direct

[front]                     # first hop
source = "airport"          # airport = every node in your subscription; nodes = only [[front.nodes]]
strategy = "url-test"       # url-test / select / fallback
# subscription = "https://…"  # only for the full YAML: download the subscription itself (override scripts keep the client's)

[[landing]]                 # landing nodes (any number). Fields other than name/via go straight to mihomo
name = "🏠 Landing-US"
type = "socks5"
server = "203.0.113.50"     # use an IP, not a domain
port = 1080
udp = false                 # whether it carries UDP; decides whether that service's UDP is blocked
via = "front"               # front / fixed / another node name (multi-hop) / none (first hop itself)

[services]                  # service → exit: front / fixed / landing name / [same-region landings]
ai = "🏠 Landing-US"
default = "front"

[custom_services.bank]      # your own service
name = "🏦 Banking"
rules = ["DOMAIN-SUFFIX,wise.com"]
via = "🏠 Landing-US"

[check]
probe_via = "ai"            # route the checker's probes through this group to test the landing path
```
</details>

### Extra protection for chain proxies

<p align="center"><img src="docs/images/en/udp-trap.svg#gh-light-mode-only" alt="UDP bypassing the landing in a chain proxy" width="100%"><img src="docs/images/en/udp-trap-dark.svg#gh-dark-mode-only" alt="UDP bypassing the landing in a chain proxy" width="100%"></p>
<p align="center"><sub><b>The UDP trap.</b> Left: socks5 and http landings often can't carry UDP, so QUIC, WebRTC and calls leave from the provider node and the site sees two IPs. Right: Airtight refuses that service's UDP, so the site only ever sees the landing. Green = TCP through the landing; red dashed = UDP.<br><b>Legend:</b> green = protected path or allowed traffic · red = leak or blocked traffic · dashed grey = a component that has stopped.</sub></p>

| Risk | How Airtight handles it |
|---|---|
| The landing fails and traffic falls back to the front node, so the exit IP changes | Service groups contain only the landing: **fail closed, never drift**. Multiple landings are same-region backups only |
| UDP skips the landing (common with socks5/http landings), so QUIC and WebRTC exit from the front | If a landing doesn't declare `udp = true`, UDP for that service is blocked; the checker compares UDP and TCP exits through STUN |
| A landing written as a domain is resolved by local DNS, revealing where you connect | The generator and the kill switch warn; `--strict` refuses |
| Your machine connects to the landing directly, exposing your real IP to the landing vendor | The kill switch recognises `dialer-proxy` and **allows only the first hop**; landing IPs never enter the allowlist |

## Kill switch

The same commands on Linux, macOS and Windows:

| Command | What it does |
|---|---|
| `detect` | Finds the running core, its config files and the TUN adapter (Clash Verge Rev / Clash Party / FlClash / plain mihomo) |
| `doctor` | Checks leak paths specific to this OS and explains how to fix them |
| `up --config auto` | Reads the config from the running core and allows only first-hop nodes |
| `nodes` | Previews the addresses that will be allowed |
| `boot-dns` | Previews the bootstrap DNS servers that will be allowed (read from the config's `default-nameserver` and `proxy-server-nameserver`) |
| `pause 120` | Allows direct traffic for 120 seconds (hotel Wi-Fi sign-in), then restores protection, also on Ctrl-C |
| `refresh` / `status` / `down` | Reload after node changes / show status / turn off |
| `install` | Protect from boot (Linux systemd, macOS LaunchDaemon; Windows Firewall rules persist on their own) |
| `selftest` | With the switch on, tries to connect straight from the network card, around the TUN, and counts what gets out. Changes nothing |
| `guard-install` | A system service that checks the rules every 5 seconds and puts back the last set you turned on if they are removed or changed, and runs `selftest` by itself after a network change or a wake. It never turns protection on by itself |
| `helper-install --user NAME` | Off by default. Lets that one user turn protection on and off, pause, refresh and see the status without a password (the desktop app uses it) |
| `trust` / `untrust` / `networks` | Mark the current network as trusted (by the router's MAC address), unmark it, list them; used with `--trusted-lan` |
| `policy set KEY VALUE --apply` | Options every `up` adds (`trusted-lan`, `allow-vpn`, on Linux / macOS `any-tun`, `tun`, on Windows `block-services`), kept in a file only root can change; the app's Networks and other VPNs card sets the same |

<p align="center"><img src="docs/images/en/killswitch-commands.svg#gh-light-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"><img src="docs/images/en/killswitch-commands-dark.svg#gh-dark-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"></p>
<p align="center"><sub><b>Kill switch commands.</b> Run the top row once, left to right; the bottom row is for day-to-day use. Bold = Linux / macOS command, grey = the Windows equivalent. Windows firewall rules persist across reboots on their own, so Windows has no install step.</sub></p>

Options for `up`: `--allow-vpn HOST` lets another VPN reach its own server and nothing else; `--trusted-lan` opens the LAN only on networks marked with `trust`; on Linux and macOS only the TUN your config turns on is let out, and `--any-tun` lets out any TUN card. On Windows the new commands are `Selftest`, `InstallGuard`, `InstallHelper -User NAME`, `Trust` / `Untrust` / `Networks` and `Policy -Key K -Value V -Apply`, and the options `-AllowVpn`, `-TrustedLan` and `-BlockServices NAME` (see [background services on Windows](docs/windows.md)).

<p align="center"><img src="docs/images/en/guard.png#gh-light-mode-only" alt="How the guard works: rules removed or widened are put back within 5 seconds; after a network change or a wake it runs the leak test and notifies you if anything got out" width="100%"><img src="docs/images/en/guard-dark.png#gh-dark-mode-only" alt="How the guard works: rules removed or widened are put back within 5 seconds; after a network change or a wake it runs the leak test and notifies you if anything got out" width="100%"></p>
<p align="center"><sub><b>What the guard does</b> once <code>guard-install</code> (<code>InstallGuard</code>) is run. Top: the rules are put back. Bottom: the automatic leak test and its two outcomes.</sub></p>

```bash
# Linux / macOS (replace linux with macos on a Mac)
sudo ./killswitch/linux/airtight.sh detect
sudo ./killswitch/linux/airtight.sh doctor
sudo ./killswitch/linux/airtight.sh up --config auto
sudo ./killswitch/linux/airtight.sh install
```

```powershell
# Windows, in an administrator PowerShell
Set-ExecutionPolicy -Scope Process Bypass
.\killswitch\windows\airtight.ps1 Detect
.\killswitch\windows\airtight.ps1 Doctor
.\killswitch\windows\airtight.ps1 Up -Config auto
```

<p align="center"><img src="docs/images/en/killswitch-rules.svg#gh-light-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"><img src="docs/images/en/killswitch-rules-dark.svg#gh-dark-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"></p>
<p align="center"><sub><b>What the kill switch lets out.</b> Rows are kinds of outbound traffic; ✓ green = allowed, ✗ red = blocked. Each column shows the rule or set that does it on that OS, in the names you'll see in <code>status</code> or the firewall UI.</sub></p>

Besides the egress allowlist, the kill switch also:
- **Blocks DNS (53/853) to LAN addresses**, so apps can't skip the TUN and ask your router. Add `--allow-lan-dns` if you need an internal DNS server.
- **Covers the Linux FORWARD chain**, so Docker, virtual machines and hotspot sharing are protected too.

## Check your setup

On a phone, open the [leak checker](https://areswei.github.io/airtight/check/) in the browser. On a computer you can also run the script.

What they check:

| Check | Leak it catches |
|---|---|
| Single exit | Requests to several services leave from more than one IP (nodes switching, or some traffic taking another path) |
| Expected exit | The exit is not your landing IP, or not in the country you pinned |
| UDP exit | WebRTC, QUIC and calls leave from a different IP than TCP |
| WebRTC local address (web) | Web pages can read a public address straight off your network card, usually a global IPv6, with no packet sent |
| IPv6 | IPv6 goes out directly, or from a different country than IPv4 |
| DNS resolver | The resolvers that really look names up for you are in your country. Two services cross-check this (bash.ws, and Mullvad in the script). A **notice** means none is in your country but some are not where your exit is: sites that locate you by your resolver see that country, and its operator sees the names you look up |
| DoT, kill switch (script) | Port 853 reaches the internet; traffic still leaves when the proxy core is killed |
| Time zone and language (web) | Not a network leak: the browser's time zone or language points to your country while the exit is elsewhere. Shown as a notice |

The script ends with one of three verdicts: **sealed** (every check ran and passed), **leaking** (at least one leak), or **not proven** (no leak found, but a check could not run, so it is not a pass). Exit codes 0, 1 and 3.

<p align="center"><img src="docs/images/en/checker-result.png#gh-light-mode-only" alt="The leak checker on two phones: one run sealed, 7 of 7 passed; one leaking, with the DNS resolver in the user's own country (simulated data)" width="100%"><img src="docs/images/en/checker-result-dark.png#gh-dark-mode-only" alt="The leak checker on two phones: one run sealed, 7 of 7 passed; one leaking, with the DNS resolver in the user's own country (simulated data)" width="100%"></p>
<p align="center"><sub><b>The leak checker on a phone</b>: the real page after two runs, a sealed one and one with two leaks, each beside a row of what it found. The network is answered with documentation addresses. Ring and labels: teal = pass, red = leak found, amber = could not be decided (for example, the network was down), grey = skipped.</sub></p>

```bash
python3 check/airtight_check.py
python3 check/airtight_check.py --expect-exit 203.0.113.50            # chain: exit must be the landing IP
sudo python3 check/airtight_check.py --kill-cmd "pkill -9 mihomo"     # test the kill switch
python3 check/airtight_check.py --expect-exit JP --home US            # pinned region: every exit in Japan; you are in the US
```

## How it's tested

<p align="center"><img src="docs/images/en/tested.png#gh-light-mode-only" alt="What CI tests on every push: 3 systems drilled, the core killed 20 times per run, median recovery at most 2 s, 2 published attacks replayed, 54 audit checks, 20,000 fuzzed configs" width="100%"><img src="docs/images/en/tested-dark.png#gh-dark-mode-only" alt="What CI tests on every push: 3 systems drilled, the core killed 20 times per run, median recovery at most 2 s, 2 published attacks replayed, 54 audit checks, 20,000 fuzzed configs" width="100%"></p>
<p align="center"><sub><b>The numbers behind the checks below.</b></sub></p>

Every push runs these on real GitHub runners ([`ci.yml`](.github/workflows/ci.yml)):

| Check | What it proves |
|---|---|
| **End to end on Linux** ([`tests/e2e_linux.sh`](tests/e2e_linux.sh)) | A real mihomo core, TUN and nftables in two network namespaces, with an ISP DNS server, a DoT server and STUN servers that log every visitor. First it shows the leak paths are open and that killing the core leaks when there is no kill switch. Then, with the kill switch on: sites go through the relay and names are resolved at the far end; the ISP's DNS never sees a query from you, not even one sent straight to it; DoT reaches nobody; STUN (what WebRTC uses) sees the relay, not you; UDP for a landing without UDP is refused rather than sent around it; DIRECT sites open; apps bound to the network card are blocked; nothing reaches the landing directly (not even the core). After the core is killed, TCP, UDP, DNS and DIRECT sites are all blocked |
| **Kill-switch drills on Windows and macOS** ([`tests/e2e_windows.ps1`](tests/e2e_windows.ps1), [`tests/e2e_macos.sh`](tests/e2e_macos.sh)) | A real mihomo core running as SYSTEM or root, behind the real Windows Firewall or pf. Apps can't leave on the network card (TCP, UDP DNS, STUN, DoT); the core is killed 20 times in a row and nothing gets out while it is down; thousands of connections while Refresh rebuilds the rules; a TunnelVision /32 route (CVE-2024-3661) and a TunnelCrack LocalNet subnet open no way out; the guard puts deleted or widened rules back; the helper runs its allowed commands and nothing else; `--allow-vpn` and trusted networks open only what they should; `selftest` and the guard's own test report a way out that was opened on purpose. The Linux drill runs the same chaos checks, and every drill prints its leak bound |
| Scripts | `airtight.ps1` parses in Windows PowerShell 5.1 and passes its unit tests; the generated pf rules load in `pfctl`; the macOS script runs on bash 3.2 |
| Desktop app | The Protect page and the web pages are checked in Chromium and WebKit, light and dark (contrast, the QR code), and in the real app window on Linux (WebKitGTK) and Windows (WebView2), including the leak notification and start at login; on Windows, the script refuses every action but the read-only `Services` without administrator rights, and the app's elevated actions run from the protected copy; the updater's `latest.json` and signatures are checked |
| Configs | Every preset loads in mihomo and in Concord (FlClash 0.9.6 and later); the override script gives the same config as the YAML; the files in `config/` match the generator |
| Web generator | It produces the same files as the command line, also under Pyodide (the browser's Python) |
| Config audit | It finds every leak planted in 5000 leaky configs per format, and nothing in 2500 safe ones or in Airtight's own presets; 20000 random and mangled configs per run never crash it or the fix; also under Pyodide |

The [acceptance workflow](.github/workflows/accept.yml) also installs the real `.dmg` and `setup.exe` on hosted macOS and Windows and works through the release checklist, and a [nightly run](.github/workflows/nightly.yml) kills the core 200 times.

## Good to know

- **Losing connectivity is by design.** With the kill switch on, nothing reaches the internet unless the proxy is running. Run `down` when you need a direct connection.
- **Direct sites need the core to be recognisable.** The kill switch lets the proxy core's own connections through (so your country's sites still load) when the core runs as root on macOS or as SYSTEM in service mode on Windows, and on Linux when the config sets `routing-mark` (generated configs do). `doctor` tells you if it can't. Add `--no-core-direct` / `-NoCoreDirect` to block those too. On Windows, letting SYSTEM through lets every LocalSystem service through as well: `Doctor` lists the third-party ones, and `-BlockServices NAME` blocks the ones you name.
- **Node addresses change.** If the proxy stops connecting after your provider updates nodes, run `refresh`.
- **LAN traffic is allowed** (printers, NAS, casting), but DNS to LAN addresses is blocked. Use `--no-lan` / `-NoLan` for the strictest mode, or `--trusted-lan` / `-TrustedLan` to open it only on networks you marked with `trust`.
- **Other VPNs are blocked too.** A work VPN can't reach its server while the switch is on. Let it through with `--allow-vpn HOST` / `-AllowVpn HOST`; a landing node is never let through this way.
- **`down` leaves the guard and the helper installed.** The guard never turns protection on by itself. `guard-uninstall` / `helper-uninstall` (`UninstallGuard` / `UninstallHelper`) remove them.
- **In-app updates are signed.** The desktop app installs a new version only when its signature matches the key built into the app.
- **The app never runs a script others could change as administrator.** It checks the kill switch script's hash, then runs that exact copy from a folder only administrators (root on macOS and Linux) can write to.
- **Don't point system DNS at your router.** Those queries bypass the TUN and will be blocked. `doctor` detects this and shows the fix.
- **iOS has no system-level kill switch.** See the [iPhone guide](docs/ios.md) for what Airtight does instead.
- **Messages are in English** for the kill switch, the checker and the generator. They switch to Chinese when the system language is Chinese or `AIRTIGHT_LANG=zh` is set (with sudo: `sudo AIRTIGHT_LANG=zh ./airtight.sh …`; in PowerShell: `$env:AIRTIGHT_LANG='zh'`). Generated config files are the same either way.
- **WebRTC local addresses** are read by the page itself, so no proxy can hide them. If the checker shows a public one, turn off IPv6 on the network card, or limit WebRTC in the browser (Firefox: `media.peerconnection.ice.default_address_only`; Chrome: the WebRTC Network Limiter extension).
- **This is not an anonymity tool.** Airtight fixes technical leaks. Time zone, language, browser fingerprinting and account linking are out of scope.
- For network research and personal privacy. Follow the laws where you live.

## Roadmap

- [x] Topology generator: direct, chain, relay, multi-landing, double chain
- [x] mihomo JS (FlClash) and Shadowrocket output
- [x] Browser leak checker that works on iPhone
- [x] Per-OS guides with `detect` / `doctor` / `pause`
- [x] End-to-end leak regression with a real mihomo core in CI
- [x] Config generator in the browser
- [x] Config audit for any mihomo / Clash or Shadowrocket config
- [x] Desktop app with one-click import
- [x] Kill switch that puts itself back (guard), with a leak self-test and a leak notification
- [x] Kill-switch drills on Windows and macOS in CI
- [x] Signed in-app updates
- [x] sing-box output, and a kill switch that reads sing-box configs
- [ ] Stash output
- [ ] OpenWrt gateway mode

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report leaks privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
