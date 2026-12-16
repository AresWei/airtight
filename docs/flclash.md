# FlClash (Windows first, Android too)

**English** | [简体中文](zh-CN/flclash.md)

FlClash 0.9.5 and earlier run the mihomo core; 0.9.6 (December 2026) and later run [Concord](https://github.com/concord-net/concord), a Rust core that reads the same Clash profiles. On every push, CI loads every preset and every override script with `concord -t`, in its desktop and Android modes, and none gives a warning. The leak tests (TUN, DNS, the kill switch) still run on mihomo only, so after moving to 0.9.6, run the [leak checker](https://areswei.github.io/airtight/check/) once. There are two ways in, and **the override script is recommended**: your subscription keeps updating, your nodes stay as they are, and Airtight takes over DNS, TUN, groups and rules.

| Method | File | Use it when |
|---|---|---|
| **Override script** (recommended) | [`config/scripts/<topology>.js`](../config/scripts/) | You have a provider subscription and want it to keep updating |
| Import YAML | [`config/topologies/<topology>.yaml`](../config/topologies/) | You write nodes directly into the config |

Both give the same result: CI runs the JS script and compares it field by field with the YAML.

## Windows, step by step

<p align="center"><img src="images/en/flclash-dashboard-en.png" alt="FlClash dashboard with Profiles, Tools and the TUN switch marked" width="100%"></p>
<p align="center"><sub>FlClash's own screenshot (macOS build, from <a href="https://github.com/chen08209/FlClash">chen08209/FlClash</a>, GPL-3.0). The Windows app has the same layout.</sub></p>

### 1. Generate your configuration

The quickest way is the [config generator](https://areswei.github.io/airtight/generate/): pick FlClash, then copy or download the script. Or use a preset as is, or copy a profile, fill in your landing details and generate:

```powershell
python tools\airtight_gen.py profiles\chain.toml -t mihomo-js -o my-airtight.js
```

### 2. Turn on the script in FlClash

Menu names below are FlClash's own English strings (version 0.9.x).

<p align="center"><img src="images/en/flclash-tools-en.png" alt="FlClash Tools page with Advanced configuration marked" width="100%"></p>
<p align="center"><img src="images/en/flclash-profiles-en.png" alt="FlClash Profiles page with the subscription card marked" width="100%"></p>
<p align="center"><sub><b>FlClash on Windows: where the script goes.</b> Real FlClash 0.9.5 Windows screens. 0.9.6 uses the same menu names (checked against its <code>arb/intl_en.arb</code>), but its navigation and icons were refreshed, so its screens can look a little different. The interface text was translated in the image to FlClash's own English strings (from its <code>arb/intl_en.arb</code>), so every label matches the English app. Subscription names and usage are blurred.<br><b>Legend:</b> the teal frame marks the control to use; the numbered line under each screen is that step, and the dotted lines are follow-up settings on the same page.</sub></p>

1. **Tools → Advanced configuration → Script** → add a script, name it `Airtight`, paste all of `my-airtight.js` and save.
2. **Profiles** → **right-click your subscription** (long-press on a phone) → **Extend** → **Script** → **Extend script** → choose `Airtight`.
3. **Tools → Advanced configuration → DNS**: leave the **Override entries** empty. FlClash says added entries "replace the DNS of URL and file profiles", which would undo Airtight's DNS.
4. **TUN**: turn it on from the dashboard tile (or **Tools → Advanced configuration → Network**). FlClash notes that "TUN works only in administrator mode", so run FlClash as administrator.
5. Keep IPv6 off.

### 3. Kill switch

On Windows, FlClash writes its running config to `%APPDATA%\com.follow\clash\config.yaml` and keeps subscriptions in `profiles\` next to it. The kill switch finds them on its own:

```powershell
.\killswitch\windows\airtight.ps1 Detect          # should list configs under com.follow\clash
.\killswitch\windows\airtight.ps1 Doctor
.\killswitch\windows\airtight.ps1 Up -Config auto
```

Landing nodes in a chain are recognised and **never** allowed direct; only your provider's first-hop nodes are.

Sites that go direct (your own country's, or Chinese sites when you are in China) keep working with the kill switch on: on Windows FlClash starts the core through its helper service, so the core runs as SYSTEM, which the kill switch lets through. `Doctor` confirms it ("The proxy core runs as SYSTEM").

### 4. Check

```powershell
python check\airtight_check.py --expect-exit <landing IP> --kill-cmd "taskkill /F /IM FlClashCore.exe"
```

You can also open the [leak checker](https://areswei.github.io/airtight/check/) in your browser. It adds a browser-level check of the WebRTC UDP exit.

## FlClash pitfalls

| Issue | What happens | Fix |
|---|---|---|
| DNS **Override entries** | Entries under Advanced configuration → DNS replace the profile's DNS | Keep the list empty |
| System proxy only | Only apps that honour system proxy settings use the proxy; others go direct | Use TUN, not system proxy alone |
| Portable build's config folder | The portable build still writes to `%APPDATA%\com.follow\clash` | `-Config auto` works as usual |
| Switching subscriptions | The new subscription's node IPs aren't on the allowlist yet | Run `Refresh` after switching |
| Rules you add yourself (0.9.6 and later) | Concord refuses the whole profile over one rule it can't read, such as an unknown rule type or a port above 65535, and runs an empty profile that sends everything direct | Check the edited profile with the [config audit](https://areswei.github.io/airtight/audit/), or with `concord -t -c config.yaml` ([Concord releases](https://github.com/concord-net/concord/releases)) |

## Android

The same script works on Android: add it under Tools → Advanced configuration → Script, attach it with Profiles → long-press → Extend, keep the DNS override entries empty, and start the VPN. Android itself provides the kill switch:

1. **Settings → Network & internet → VPN → gear icon next to FlClash**
2. Turn on **Always-on VPN**
3. Turn on **Block connections without VPN**

With both on, every app loses internet access whenever FlClash disconnects. Android enforces this for any VPN-type client (FlClash, Clash Meta for Android, SFA, Hiddify). Android's own connectivity checks are exempt; that's a system design choice, not a client problem.

Apps excluded under FlClash's per-app proxy settings go direct, so exclude only apps that truly need it.
