# iPhone and iPad (Shadowrocket)

**English** | [简体中文](zh-CN/ios.md)

> Also applies to Shadowrocket on Apple silicon Macs.

First, the limits of iOS: **apps can't install firewall rules, so iOS has no hard kill switch that cuts traffic the moment the proxy dies.** The one system mechanism that comes close (`includeAllNetworks` in a VPN profile) can only be turned on by the app developer, has known problems, and mainstream proxy apps don't expose it. On iPhone, Airtight relies on three layers instead: **a configuration that closes the leak paths, On Demand to shorten any gap, and the leak checker to verify the result.**

<p align="center"><img src="images/en/shadowrocket-setup-en.png" alt="Shadowrocket Config, Home and Settings screens with the eight setup steps marked" width="100%"></p>
<p align="center"><sub>Real Shadowrocket screens (English UI) with subscription names and usage blurred. The app follows the system language; change it under Settings → Language.<br><b>Legend:</b> each teal frame marks the control to use; its number matches the step listed under the screens.</sub></p>

## 1. Import the configuration

Pick a topology in [`config/shadowrocket/`](../config/shadowrocket/) and copy the file's **Raw** URL on GitHub.

> **Config** tab → **+** in the top right → paste the URL → download → tap the config → **Use Config**. A ✓ marks the config in use.

Or make one in the browser with the [config generator](https://areswei.github.io/airtight/generate/): pick Shadowrocket, tap **Download** on your iPhone, open the file in **Files** and share it to Shadowrocket, then tap it under **Config** → **Use Config**. The generator lists the in-app steps for your setup.

Or generate one from your own profile:

```bash
python3 tools/airtight_gen.py profiles/chain.toml -t shadowrocket -o my.conf
```

## 2. Finish the proxy chain in the app (chain topologies only)

Shadowrocket sets proxy chains in the app, not in the config file. The generator writes the exact steps at the end of the `.conf` file, for example:

1. Add the landing node (for example a residential socks5) with **+** on the **Home** tab. **Its remark must match the name in the config** exactly. The `chain` preset uses `🏠 Landing-US`; the end of every `.conf` lists the exact names, and the generator prints them too.
2. Tap the ⓘ next to the node to open **Edit Server**, scroll down to **Proxy Pass**, choose `🛫 Front` under **Proxy Group**, then tap **Save**.
3. On the Home tab, set **Global Routing** to **Config**. With **Proxy**, every rule in the config is ignored, including the landing routes and leak protections.

<p align="center"><img src="images/en/shadowrocket-chain-en.png" width="640" alt="Shadowrocket Edit Server and Proxy Pass screens with the four chain steps marked"></p>
<p align="center"><sub><b>Proxy chain in Shadowrocket.</b> Left: Edit Server for your landing node. Right: the Proxy Pass list, where proxy groups from the config in use appear at the top (the groups shown are from the author's own config; with an Airtight config you will see 🛫 Front). Subscription names and usage are blurred.</sub></p>

If the remark doesn't match, the service group can't find the node and falls back to `REJECT`: you lose access, but nothing leaks.

## 3. What the configuration already does for you

| Setting | Effect | Without it |
|---|---|---|
| `close-if-proxy-chain-missing = true` | **Refuses** the connection if the relay in a chain is missing | Shadowrocket skips the relay and connects to the landing directly, so the landing vendor sees your real IP |
| `udp-policy-not-supported-behaviour = REJECT` | Drops UDP when the node can't carry it | UDP goes out directly; QUIC and calls expose your real IP |
| `fallback-dns-server` set to DoH | Encrypted DNS even when the main DNS fails | Left empty, it falls back to system DNS, which is your ISP |
| `dns-server` uses overseas DoH, forced through the proxy (strict mode) | No local DNS provider sees your lookups | — |
| `dns-direct-system = false` | Direct domains don't use system DNS either | Lookups for direct domains go to your ISP |
| `hijack-dns` | Catches apps that hard-code 8.8.8.8 and similar | Some apps bypass the config and query directly |
| `ipv6 = false` | IPv6 off | Nodes are usually IPv4 only, so IPv6 would go direct |
| `bypass-system = false` | System services follow the rules too | iCloud and other system traffic goes direct |
| Rule sets use only `no-resolve` lists | Matching rules never triggers a local DNS lookup | Each IP rule would first resolve the domain locally |
| No group contains `DIRECT` | If nodes fail, requests fail | Silent direct connection |

If local (domestic) sites become slow, add this to your profile:

```toml
[shadowrocket]
dns = "balanced"   # local DoH: faster local sites, but the local DNS provider sees the domains you look up
```

## 4. Settings in the app

> Chinese labels in brackets match the screenshot above.

| Where | Setting | Why |
|---|---|---|
| Home → **Global Routing** | **Config** | Any other mode bypasses the rules in the config |
| Settings → Tunnel section → **On Demand** | On | The closest thing to a kill switch on iOS: Shadowrocket reconnects as soon as possible |
| Settings → Tunnel section → **Proxy** | Proxy type `None` (TUN) | Only full TUN covers apps that ignore HTTP proxy settings |
| Settings → Tunnel section → **UDP** | Forwarding on only if the landing supports UDP | Otherwise leave it off and let `REJECT` in the config handle UDP |
| Apple ID → iCloud → **Private Relay** | Off | Safari traffic would exit through Apple's relay instead of your proxy |
| Wi-Fi details → **Limit IP Address Tracking** | Off | Same reason |

## 5. Check

With Shadowrocket on, open the [leak checker](https://areswei.github.io/airtight/check/) in Safari, enter your landing IP and run the checks.

<p align="center"><img src="images/en/checker-result.png#gh-light-mode-only" alt="The leak checker on two phones: one run sealed, 7 of 7 passed; one leaking, with the DNS resolver in the user's own country (simulated data)" width="100%"><img src="images/en/checker-result-dark.png#gh-dark-mode-only" alt="The leak checker on two phones: one run sealed, 7 of 7 passed; one leaking, with the DNS resolver in the user's own country (simulated data)" width="100%"></p>
<p align="center"><sub><b>Leak checker results</b>, a sealed run and a leaking one, shown with simulated data. Ring and labels: teal = pass, red = leak found, amber = could not be decided (for example, the network was down), grey = skipped.</sub></p>

- Chain configs include **exit probe** rules: the checker's requests travel through the AI service group, so you see the landing path's real exit.
- The **UDP exit** check uses WebRTC, which directly confirms that `udp-policy-not-supported-behaviour` works.
- The **DNS resolver** check confirms that, in strict mode, lookups really leave through the proxy.

## Please confirm on your device

These behaviours come from the official manual but can vary by app version. Run the checker once to confirm:
- `policy-regex-filter` in custom groups correctly excludes the landing node.
- In strict mode, `dns-server` lookups really go through the proxy (the DNS resolver check should show an overseas resolver).
