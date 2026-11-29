# FlClash (Windows first, Android too)

**English** | [简体中文](zh-CN/flclash.md)

FlClash runs the mihomo core, so it can use Airtight configurations directly. There are two ways in, and **the override script is recommended**: your subscription keeps updating, your nodes stay as they are, and Airtight takes over DNS, TUN, groups and rules.

| Method | File | Use it when |
|---|---|---|
| **Override script** (recommended) | [`config/scripts/<topology>.js`](../config/scripts/) | You have a provider subscription and want it to keep updating |
| Import YAML | [`config/topologies/<topology>.yaml`](../config/topologies/) | You write nodes directly into the config |

Both give the same result: CI runs the JS script and compares it field by field with the YAML.

## Windows, step by step

<p align="center"><img src="images/en/setup-flclash-windows.svg" alt="Windows setup with FlClash in five steps" width="100%"></p>

### 1. Generate your configuration

Use a preset as is, or copy a profile, fill in your landing details and generate:

```powershell
python tools\airtight_gen.py profiles\chain.toml -t mihomo-js -o my-airtight.js
```

### 2. Turn on the script in FlClash
1. **Profiles** → **Script** in the top right → New. Paste all of `my-airtight.js` and save.
2. Open your subscription's settings and choose this script as its override.
3. **Turn off FlClash's own "Override DNS".** While it's on, FlClash replaces the script's DNS section, and protections such as the overseas DoH default and `respect-rules` stop working.
4. **Settings → Virtual NIC / TUN**: on. Grant administrator rights the first time.
5. Keep IPv6 off.

> Menu names vary between versions; follow the function described.

### 3. Kill switch

On Windows, FlClash writes its running config to `%APPDATA%\com.follow\clash\config.yaml` and keeps subscriptions in `profiles\` next to it. The kill switch finds them on its own:

```powershell
.\killswitch\windows\airtight.ps1 Detect          # should list configs under com.follow\clash
.\killswitch\windows\airtight.ps1 Doctor
.\killswitch\windows\airtight.ps1 Up -Config auto
```

Landing nodes in a chain are recognised and **never** allowed direct; only your provider's first-hop nodes are.

### 4. Check

```powershell
python check\airtight_check.py --expect-exit <landing IP> --kill-cmd "taskkill /F /IM FlClashCore.exe"
```

You can also open the [leak checker](check/) in your browser. It adds a browser-level check of the WebRTC UDP exit.

## FlClash pitfalls

| Issue | What happens | Fix |
|---|---|---|
| "Override DNS" switch | Replaces the whole DNS section of the config | Turn it off |
| System proxy only | Only apps that honour system proxy settings use the proxy; others go direct | Use TUN, not system proxy alone |
| Portable build's config folder | The portable build still writes to `%APPDATA%\com.follow\clash` | `-Config auto` works as usual |
| Switching subscriptions | The new subscription's node IPs aren't on the allowlist yet | Run `Refresh` after switching |

## Android

The same script works on Android: paste the script, turn off "Override DNS", start the VPN. Android itself provides the kill switch:

1. **Settings → Network & internet → VPN → gear icon next to FlClash**
2. Turn on **Always-on VPN**
3. Turn on **Block connections without VPN**

With both on, every app loses internet access whenever FlClash disconnects. Android enforces this for any VPN-type client (FlClash, Clash Meta for Android, SFA, Hiddify). Android's own connectivity checks are exempt; that's a system design choice, not a client problem.

Apps excluded under FlClash's per-app proxy settings go direct, so exclude only apps that truly need it.
