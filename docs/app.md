# Desktop app

[中文](zh-CN/app.md)

One window for the three tools: make a config, audit a config, check for leaks. It works offline and adds what a web page cannot do: hand the config straight to the proxy app.

Install it with one command. The script downloads the installer from the [releases](https://github.com/AresWei/airtight/releases), checks it against the release's `SHA256SUMS`, and installs it for your user:

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/AresWei/airtight/main/app/install.ps1 | iex
```

```bash
# macOS and Linux
curl -fsSL https://raw.githubusercontent.com/AresWei/airtight/main/app/install.sh | bash
```

Or download it yourself from the releases page:

| System | File |
|---|---|
| Windows | `Airtight_…_x64-setup.exe` |
| macOS (Intel and Apple silicon) | `Airtight_…_universal.dmg` |
| Linux | `.AppImage`, `.deb` or `.rpm` |

The app is not code-signed. Installed with the command above, it starts without a warning. Downloaded with a browser, the system warns on first start:

- **Windows:** "Windows protected your PC" → **More info** → **Run anyway**.
- **macOS:** open it once, then go to **System Settings → Privacy & Security** and choose **Open Anyway**.

You can check that a download was built by this repository's CI from the tagged source:

```bash
gh attestation verify Airtight_0.5.0_x64-setup.exe -R AresWei/airtight
```

or compare it with `SHA256SUMS` in the release.

## One-click import

Answer the four questions, choose your app, and press **Import**.

| App | What happens |
|---|---|
| FlClash, Clash Verge Rev, Clash Party | The app opens and offers to add the profile "Airtight". Select it and turn on TUN |
| Other mihomo clients | You get a local address to add as a profile |
| sing-box (macOS) | The sing-box app offers to add the remote profile "Airtight". Select it and start. On Windows and Linux, which have no sing-box app, download the file and run it from the command line |
| Shadowrocket (iPhone) | A QR code. Scan it with the iPhone's Camera and open the link in Shadowrocket |

How the config travels:

- **To a proxy app on this computer:** it is fetched from `127.0.0.1`, under an address that starts with a random secret. There is no server anywhere else. Your subscription link and landing password are written into the config and stay on this machine.
- **To an iPhone:** the phone fetches it from this computer over your Wi-Fi, on a fresh address that stops working after five minutes. On the local network the file is not encrypted, so on a shared or public Wi-Fi download the file and use AirDrop instead.

One-click import uses the full config file, which downloads your subscription itself, so it needs your subscription link. sing-box cannot download a subscription, so for it the app downloads your Clash subscription once (or you paste it or open the file) and puts the nodes in the config: import again when your provider changes its nodes. The Protect page finds the config of a sing-box run from the command line; with the sing-box app on macOS, turn on the kill switch from Terminal with the downloaded file (`sudo ./airtight.sh up --config airtight.json`). The proxy app updates the profile from the same local address; keep Airtight open when it does, or change your answers and import again.

## Protect: the kill switch and the self-test

The **Protect** page turns the kill switch on and off without a terminal.

- **Turn on** first shows what will change: when the proxy stops, the whole computer goes offline; it stays on after a restart; other VPNs are blocked; and how to undo it if the app won't open. You tick that you understand, then the system asks for your password (UAC on Windows). Make sure the proxy app is running and connected first.
- **Turn off**, **Pause 2 minutes** (for a Wi-Fi sign-in page) and **Diagnose** work the same way.
- **Leak test** (shown while the switch is on) runs the kill switch's `selftest`: it connects straight from the network card, around the proxy, and says how many attempts were blocked and how many got out. It changes nothing; it asks for the password like Diagnose.
- **Automatic leak test.** When the guard has tested by itself (after a network change, a wake or a re-arm), the card shows when and why, and how many attempts were blocked; anything that got out shows as a warning. Nothing is shown while the switch is off.
- **A system notification on a leak.** While the app is open, it looks at that result every 10 seconds; when a new one has anything out, it shows one system notification (also for one already there when the app starts), in the page's language. The page itself is given no notification permission: only the app's own code sends it.
- **Start at login and keep running in the tray** (off by default). With it on, the app starts at login without a window, a tray icon opens it (its menu also quits), and closing the window hides it instead of quitting, so the leak notification still reaches you. The login entry is the only record of the choice, and it is only ever your own user's, even if the app runs as administrator: a login item on macOS, the Run key under your user on Windows, `~/.config/autostart` on Linux (the tray needs the AppIndicator library most desktops have). Starting the app a second time while it runs in the tray opens a second window for now.
- **Networks and other VPNs** keeps the settings every Turn on uses: open the local network only on networks you trust (with **Trust this network** and **Stop trusting this network**), another VPN's servers to let through, and, on macOS and Linux, any TUN card. Changing one asks for administrator rights; when protection is on, the rules are rebuilt at once. The helper and the command line use the same settings.
- **Background programs that run as SYSTEM** (Windows). The kill switch lets SYSTEM through so a client in service mode keeps its direct sites, and that lets other LocalSystem services out too while the proxy is down. This card lists the third-party ones (Microsoft Defender's own are recognised and not counted), leaves a proxy client's own service unticked, and **Apply** blocks the ticked ones with one administrator prompt. Details in the [Windows guide](windows.md).
- The kill switch scripts are built into the app. Before one runs as administrator, the app reads it once and checks its SHA-256 against the copy in the app, so a script changed on disk is refused, and then runs exactly those bytes from a folder only administrators can write to (`Program Files\Airtight Kill Switch\run` on Windows, a root-only temporary folder on macOS and Linux).
- The app and the web pages follow the system's dark setting, where the web view reports it (on Linux, newer WebKitGTK builds with desktop portal support).

The **full self-test** runs the leak check at the moments leaks usually happen, and you do each event yourself:

| Step | What you do first |
|---|---|
| Baseline | Nothing: proxy connected, kill switch on |
| Network change | Turn Wi-Fi off and on, or switch to a phone hotspot |
| Sleep and wake | Sleep for at least a minute, then wake |
| Proxy restart | Quit the proxy app and open it again |
| Failure drill | Quit the proxy app and leave it closed: nothing may get out |

The result is one of three: **sealed** (every step ran and passed), **leaking** (any step found a leak), or **not proven** (no leak found, but a step was skipped or could not finish, so it is not a pass). **Copy report** gives a text summary to keep or share; it contains exit IPs.

## Build it yourself

```bash
cd app
npm ci
npx tauri build        # needs Rust; on Linux also libwebkit2gtk-4.1-dev and libgtk-3-dev
```

The pages come from `docs/`, the same files as the website. `app/build-ui.mjs` copies them and ships Pyodide and the Python sources inside the app, so nothing is loaded from a CDN.
