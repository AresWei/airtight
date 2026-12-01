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
| Shadowrocket (iPhone) | A QR code. Scan it with the iPhone's Camera and open the link in Shadowrocket |

How the config travels:

- **To a proxy app on this computer:** it is fetched from `127.0.0.1`, under an address that starts with a random secret. There is no server anywhere else. Your subscription link and landing password are written into the config and stay on this machine.
- **To an iPhone:** the phone fetches it from this computer over your Wi-Fi, on a fresh address that stops working after five minutes. On the local network the file is not encrypted, so on a shared or public Wi-Fi download the file and use AirDrop instead.

One-click import uses the full config file, which downloads your subscription itself, so it needs your subscription link. The proxy app updates the profile from the same local address; keep Airtight open when it does, or change your answers and import again.

## Build it yourself

```bash
cd app
npm ci
npx tauri build        # needs Rust; on Linux also libwebkit2gtk-4.1-dev and libgtk-3-dev
```

The pages come from `docs/`, the same files as the website. `app/build-ui.mjs` copies them and ships Pyodide and the Python sources inside the app, so nothing is loaded from a CDN.
