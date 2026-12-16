# Windows

**English** | [简体中文](zh-CN/windows.md)

> Windows 10 / 11 (x64, ARM64). Run every command in an **administrator PowerShell**.
> Client menu names change between versions; follow the function described.

## Recommended clients

| Client | Core | Airtight config | Kill switch | Notes |
|---|---|---|---|---|
| **FlClash** | mihomo (0.9.5 and earlier), Concord (0.9.6 and later) | **Override script** (`config/scripts/*.js`) | `-Config auto` | See the [FlClash guide](flclash.md) |
| **Clash Verge Rev** | mihomo | Global extend config (Merge) | `-Config auto` | Install Service Mode to enable TUN |
| Clash Party (formerly Mihomo Party) | mihomo | YAML override, applied globally | `-Config auto` | Also needs service or admin mode for TUN |
| sing-box (command line) | sing-box | Generated with `-t sing-box` | `-Config auto` | Run it as administrator for TUN |
| v2rayN | Xray / sing-box | ✗ (different format) | `-NodesFile` | Kill switch and checker only; set DNS inside v2rayN |

## Three steps

<p align="center"><img src="images/en/how-it-works.svg#gh-light-mode-only" alt="How the kill switch works" width="100%"><img src="images/en/how-it-works-dark.svg#gh-dark-mode-only" alt="How the kill switch works" width="100%"></p>
<p align="center"><sub><b>How it works.</b> Left: the proxy is running, so apps go through the TUN to the core and out via the first-hop node. Right: the core has been killed and the TUN is gone. Without Airtight, apps fall back to the network card and your real IP; with Airtight, the firewall on the card lets nothing out.<br><b>Legend:</b> green = protected path or allowed traffic · red = leak or blocked traffic · dashed grey = a component that has stopped.</sub></p>

```powershell
# 0. Allow scripts for this session
Set-ExecutionPolicy -Scope Process Bypass

# 1. Import your topology from config/ into the client and turn on TUN, then:
.\killswitch\windows\airtight.ps1 Detect      # core, config files and TUN adapter found?
.\killswitch\windows\airtight.ps1 Doctor      # system-level issues first

# 2. Turn on the kill switch
.\killswitch\windows\airtight.ps1 Up -Config auto

# 3. Check (Python 3.8+)
python check\airtight_check.py --kill-cmd "taskkill /F /IM verge-mihomo.exe"
```

Firewall rules **survive reboots**, so the time between boot and the proxy starting is covered without extra setup.

<p align="center"><img src="images/en/killswitch-commands.svg#gh-light-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"><img src="images/en/killswitch-commands-dark.svg#gh-dark-mode-only" alt="Kill switch commands: detect, doctor, up, install, then status, refresh, pause and down" width="100%"></p>
<p align="center"><sub><b>Kill switch commands.</b> Run the top row once, left to right; the bottom row is for day-to-day use. Bold = Linux / macOS command, grey = the Windows equivalent. Windows firewall rules persist across reboots on their own, so Windows has no install step.</sub></p>

**Test it on your own machine.** With the switch on, `.\killswitch\windows\airtight.ps1 Selftest` tries to open connections straight from your network card, around the TUN, and counts how many get out. It changes nothing. Zero means the switch holds; any connection that gets out is listed. It tries 1.1.1.1 and 1.0.0.1 on port 80 unless you give `-To IP:PORT`, and skips addresses the switch lets out on purpose (your nodes, LAN, bootstrap DNS). With the switch off it refuses to run, because a successful attempt would show your real address.

**The guard tests by itself.** With the guard installed (`InstallGuard`), after the network changes, after a wake and after it puts the rules back, it runs the same probe and writes `selftest.json` next to `guard.json`; `Status` prints it and the app shows it. The guard runs as SYSTEM, which the rules let out by default so a client in service mode keeps working, so it makes these attempts as LOCAL SERVICE instead, which every block rule covers: a one-off task under `\Airtight\` with a fixed script, removed as soon as it answers, writing only to a folder that SYSTEM, Administrators and LOCAL SERVICE may change.

## What the kill switch lets out

<p align="center"><img src="images/en/killswitch-rules.svg#gh-light-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"><img src="images/en/killswitch-rules-dark.svg#gh-dark-mode-only" alt="Table of outbound traffic the kill switch allows or blocks on Linux, macOS and Windows" width="100%"></p>
<p align="center"><sub><b>What the kill switch lets out.</b> Rows are kinds of outbound traffic; ✓ green = allowed, ✗ red = blocked. Each column shows the rule or set that does it on that OS, in the names you'll see in <code>status</code> or the firewall UI.</sub></p>

Check the rules at any time with `.\killswitch\windows\airtight.ps1 Status`, or open **Windows Defender Firewall with Advanced Security → Outbound Rules** and filter by group `Airtight`.

**Sites that go direct** (your own country's sites, or Chinese sites when you are in China) are opened by the proxy core itself. The main block rule skips processes running as SYSTEM, so they keep working when the core runs in your client's **service mode**; every other program stays blocked. `Doctor` shows which account the core runs as. `-NoCoreDirect` blocks SYSTEM too. Landing nodes stay blocked for everyone, the core included.

**Other services that run as SYSTEM.** Letting SYSTEM through lets every service that runs as LocalSystem through too, not just the core, so a third-party one (an updater, a sync agent, an app's own service) can connect straight out while the core or the TUN is down. `-BlockServices` gives each service you name a block rule of its own, matched by its service SID, on the same cards and addresses as the main rule; the core and other SYSTEM processes keep going direct, and nothing is blocked unless you name it. Reported in [#1](https://github.com/AresWei/airtight/issues/1).

1. `.\airtight.ps1 Doctor` lists the third-party LocalSystem services that start by themselves or are running, and says for each whether a rule can match it. Microsoft Defender's own services (WinDefend, MDCoreSvc, WdNisSvc, Sense) are listed too but not counted, when the service runs Defender's own signed program from Defender's folder with no arguments; anything else signed by Microsoft (SQL Server, Office) is counted like any other service.
2. `.\airtight.ps1 Up -Config auto -BlockServices CoworkVMService` (several names: `A,B`). Refresh, the guard and trusted-LAN switching keep the list; a new `Up` needs it again.
3. For the desktop app and the helper, whose `Up` takes no options, put it in the policy: `.\airtight.ps1 Policy -Key block-services -Value CoworkVMService -Apply`.

In the desktop app, the Protect page does steps 1 and 3 for you: the card **Background programs that run as SYSTEM**, under the kill switch, lists the same services (`.\airtight.ps1 Services` prints them as JSON, without administrator rights), leaves a proxy client's own service unticked, says why a service without a SID can't be blocked and gives its `sc.exe sidtype` line, and **Apply** writes the ticked ones to `block-services` with one password prompt. If the installed guard runs a different copy of the script, the card offers **Reinstall the guard**.

Limits:
- A service without a service SID cannot be told apart from other SYSTEM processes; `Up` warns and adds the rule anyway. `sc.exe sidtype NAME unrestricted` and a restart of that service give it one (this changes that service's own configuration); otherwise only `-NoCoreDirect` blocks it.
- `Up` refuses the service your running core belongs to, and warns about one that looks like a proxy client's when no core is running, since blocking it blocks DIRECT. With `-NoCoreDirect` SYSTEM is blocked already, and no service rule is added.
- Third-party services hosted inside `svchost.exe` are not listed by `Doctor` and not covered here.
- Traffic from a service's virtual machine (for example the Hyper-V VM behind CoworkVMService) goes through NAT, not through the service, so these rules do not cover it; see the Hyper-V row under [Leak paths specific to Windows](#leak-paths-specific-to-windows).
- After updating Airtight with the guard or the helper installed, run `InstallGuard` / `InstallHelper` again once: an older copy (in `%ProgramFiles%\Airtight Kill Switch\bin`, or in `%ProgramFiles%\Airtight` for 2.1 and earlier) would rebuild the service rules without their filter (they then block all of SYSTEM) and ignore `block-services`. `Up` warns while that copy differs from the script you run, and so does the app's card.

## Client settings

### FlClash
Full steps in the **[FlClash guide](flclash.md)**. In short: add the script under **Tools → Advanced configuration → Script**, attach it with **Profiles → right-click → Extend**, keep **DNS override entries** empty, and turn on **TUN** as administrator. `-Config auto` finds `%APPDATA%\com.follow\clash` by itself.

### Clash Verge Rev
1. **Settings → Service Mode → Install.** Without the service, TUN won't start unless Verge runs as administrator.
2. **Settings → TUN Mode**: on, stack `Mixed` or `gVisor`, **Strict Route** on.
3. **Profiles → Global Extend Config**: paste the Airtight YAML, save, then re-activate your subscription.
4. If Settings has a **DNS override** switch and it's on, Verge replaces Airtight's DNS section with its own. Turn it off, or match Airtight: overseas DoH as the default upstream, local DoH only for `geosite:cn`, no `fallback`.
5. Keep IPv6 off.

### Clash Party
1. Turn on TUN in the core settings and grant permission or install the service when asked.
2. **Override → New YAML**: paste the Airtight config and enable it globally.
3. Turn off options that take over or control DNS, or keep them identical to Airtight.

### v2rayN (Xray / sing-box)
Airtight generates mihomo configs, which v2rayN can't load. To combine them:
- Turn on TUN in v2rayN, choose a "bypass mainland" style routing preset and set remote DNS to an overseas DoH server.
- Put your node IPs in `nodes.txt` and run `.\airtight.ps1 Up -NodesFile nodes.txt`.
- Verify with the checker.

## Leak paths specific to Windows

| Leak path | Why | What Airtight does | What you can do |
|---|---|---|---|
| **Smart multi-homed name resolution** | Windows sends DNS queries to every network card at once, including your router's DNS, and uses the fastest answer | Blocks 53/853 to LAN addresses on physical cards | Group Policy: Computer Configuration → Administrative Templates → Network → DNS Client → Turn off smart multi-homed name resolution |
| IPv6 / Teredo | Nodes are mostly IPv4, so IPv6 goes straight to your ISP | Blocks `2000::/3` on physical cards | `netsh interface teredo set state disabled`; untick IPv6 in the adapter properties |
| **WSL2 in NAT mode** | WSL traffic is forwarded by Hyper-V NAT and may skip host firewall outbound rules | `Doctor` warns | Add `networkingMode=mirrored` under `[wsl2]` in `%USERPROFILE%\.wslconfig` |
| Hyper-V / Docker Desktop VMs | VMs reach the internet through vEthernet NAT | `Doctor` warns | Use a proxy inside the VM, or run Airtight (Linux) inside it |
| Browser secure DNS (DoH) | Browsers' own DoH bypasses system DNS | Config blocks common DoH hosts and port 853 | Turn off "Use secure DNS" in the browser |
| WebRTC | Browsers reveal your IP through STUN | TUN carries UDP; chain setups block UDP for the service | Limit WebRTC with a browser extension |
| New network adapters (USB tethering, docks) | Rules bind to the physical adapters present at `Up` time | — | Run `Refresh` after plugging one in |

## Everyday commands

Messages are in English, or in Chinese when the Windows display language is Chinese. To force Chinese, run `$env:AIRTIGHT_LANG='zh'` first.

| Situation | Command |
|---|---|
| Provider changed node IPs and the proxy won't connect | `.\airtight.ps1 Refresh` |
| Hotel or airport Wi-Fi sign-in page | `.\airtight.ps1 Pause -Seconds 120` (restores itself, also on Ctrl-C) |
| Turn it off for now | `.\airtight.ps1 Down` |
| Status | `.\airtight.ps1 Status` |

## Other VPNs and trusted networks

**Another VPN alongside.** TUN, TAP and WireGuard cards are never blocked, but another VPN's traffic to its own server leaves over your network card, so it is blocked. `-AllowVpn HOST` (several allowed) lets it reach that server; everything else stays blocked, and a landing node stays blocked even if you name it.

**The LAN only at home.** With `-TrustedLan` the LAN (printers, NAS, the router's page) is open only on networks you marked; a network is told by its router's MAC address. Elsewhere the LAN is closed too. Guard switches between the two when you change networks, using only the two rule sets saved at Up.

```powershell
.\airtight.ps1 Up -Config auto -TrustedLan
.\airtight.ps1 Trust -Label home       # mark this network; Untrust removes it, Networks lists them
```

**Settings every Up uses: the policy file.** `Policy -Key KEY -Value VALUE` keeps a setting in `%ProgramData%\Airtight\policy` (only SYSTEM and administrators can change it, everyone can read it), and every `Up` and `Refresh` adds it to the options you typed. Keys: `trusted-lan on|off`, `allow-vpn "HOST HOST"` and `block-services "NAME NAME"`; `off` or an empty value removes a key, `Policy` shows them, `Policy -Reset` removes the file. A policy file others can change is ignored. The desktop app's switches and the helper use the same file. A change holds from the next `Up` or `Refresh`; add `-Apply` to rebuild the rules at once when the kill switch is on (the desktop app does this, so a change asks for your password once).

```powershell
.\airtight.ps1 Policy -Key trusted-lan -Value on
.\airtight.ps1 Refresh                 # apply now when the kill switch is on
```

## Guard and helper (optional)

**Guard: the rules are put back if something changes them.** SYSTEM scheduled task `\Airtight\Guard` checks the kill switch every 5 seconds and re-applies the last rules you turned on when they are missing or were changed, by another program, a firewall tool or a typo. It uses only what was saved at Up or Refresh: no DNS lookup, no new address, so it can only restore or tighten, never widen. It never turns the kill switch on by itself: after Down it does nothing. A Pause ends on time even if the pause itself was killed. Its last result is in `%ProgramData%\Airtight\guard.json`, which the desktop app shows.

```powershell
.\airtight.ps1 InstallGuard      # remove with .\airtight.ps1 UninstallGuard
```

**Helper: on, off and pause without a password prompt.** Off by default. SYSTEM scheduled tasks `\Airtight\Up`, `UpNoCoreDirect`, `Down`, `Pause`, `Refresh`, `Status`, `Trust` and `Untrust` (this network only) that only this one user may start (not change); each runs a fixed command line from the copy in `%ProgramFiles%\Airtight Kill Switch\bin` (standard users may read it, only administrators change it), takes no arguments, and writes its output to `helper-<Name>.txt`. The desktop app uses it only when the installed copy is byte for byte the script built into the app, and asks for administrator rights as before otherwise. No network port is opened.

```powershell
.\airtight.ps1 InstallHelper -User $env:USERNAME      # remove with .\airtight.ps1 UninstallHelper
```

**The app installed from the MSI won't start?** Installing the guard or the helper with 2.1 or earlier locked `%ProgramFiles%\Airtight`, the app's own folder, to administrators. Run `icacls "C:\Program Files\Airtight" /reset /T` in an administrator PowerShell, or, once you have this version, open the app as administrator (right-click, Run as administrator) and press Diagnose: every command that needs administrator rights gives that folder its permissions back. Then run `InstallGuard` / `InstallHelper` again, which moves the copy to `%ProgramFiles%\Airtight Kill Switch\bin`.

## Getting your connection back

The kill switch fails closed, so no internet while the proxy is stopped is expected. To restore access right away:

1. Administrator PowerShell: `Remove-NetFirewallRule -Group Airtight`
2. Or open **Windows Defender Firewall with Advanced Security → Outbound Rules**, filter by group `Airtight`, and delete or disable those rules.
3. If PowerShell itself won't work, boot into Safe Mode and run step 1.
