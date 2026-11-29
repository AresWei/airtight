# macOS

**English** | [简体中文](zh-CN/macos.md)

> macOS 12 or later (Intel / Apple silicon). The kill switch works with the bash 3.2 that ships with macOS; nothing to install.
> Client menu names change between versions; follow the function described.

## Recommended clients

| Client | Core | Airtight config | Kill switch | Notes |
|---|---|---|---|---|
| **Clash Verge Rev** | mihomo | Global extend config (Merge) | `--config auto` | Switches system DNS to a public address when TUN starts, which is exactly what TUN hijacking needs |
| Clash Party | mihomo | YAML override, applied globally | `--config auto` | Asks for permission the first time TUN starts |
| FlClash | mihomo | Override script / imported config | `--config auto` | Keep DNS override entries empty; see the [FlClash guide](flclash.md) |
| Shadowrocket | Shadowrocket | `config/shadowrocket/*.conf` | `--nodes nodes.txt` | Same steps as the [iPhone guide](ios.md) |
| Plain mihomo (launchd) | mihomo | As `config.yaml` | `--config auto` | Advanced |

## Three steps

<p align="center"><img src="images/en/how-it-works.svg" alt="How the kill switch works" width="100%"></p>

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

| Situation | Command |
|---|---|
| Provider changed node IPs | `sudo ./airtight.sh refresh` |
| Wi-Fi sign-in page | `sudo ./airtight.sh pause 120` |
| Turn it off for now | `sudo ./airtight.sh down` |
| Status | `sudo ./airtight.sh status` |

## Getting your connection back

```bash
sudo pfctl -a com.apple/250.Airtight -F all          # clear Airtight rules
sudo launchctl bootout system /Library/LaunchDaemons/dev.airtight.killswitch.plist   # stop boot protection
```
