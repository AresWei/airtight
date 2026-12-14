//! Airtight desktop app: the web pages (generator, config audit, leak check) in a window, plus what a
//! web page cannot do: hand a config to the proxy apps on this computer, or to a phone on the same Wi-Fi.
//!
//! No remote server is involved. Configs are served from this computer only:
//!  - to local proxy apps from 127.0.0.1, under a path that starts with a random secret;
//!  - to a phone from the LAN address, on a one-time link that stops working after five minutes.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

mod alert;
mod bg;
mod killswitch;
mod update;

use serde::Serialize;
use tauri::Manager;

/// The only files the app ever serves.
const FILES: [&str; 4] = ["airtight.yaml", "airtight.conf", "airtight.js", "airtight.json"];
const PORTS: std::ops::Range<u16> = 47810..47820;
const LAN_SHARE: Duration = Duration::from_secs(300);
/// Links the app may open: the proxy apps' import schemes, and web pages in the browser.
const LINK_SCHEMES: [&str; 7] = ["flclash://", "clash-verge://", "clash://", "mihomo://", "sing-box://", "https://", "http://127.0.0.1:"];
/// A subscription larger than this is not a subscription.
const SUB_MAX: usize = 16 << 20;

struct Local {
    dir: PathBuf,
    token: String,
    port: u16,
}

fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// `/<token>/<file>` → the file name, only for the right token and a known file.
fn resolve<'a>(path: &'a str, token: &str) -> Option<&'a str> {
    let path = path.split('?').next().unwrap_or("");
    let rest = path.strip_prefix('/')?.strip_prefix(token)?.strip_prefix('/')?;
    FILES.contains(&rest).then_some(rest)
}

fn respond(request: tiny_http::Request, body: Option<Vec<u8>>, name: &str) {
    let header = |k: &str, v: &str| tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap();
    let _ = match body {
        Some(body) => request.respond(
            tiny_http::Response::from_data(body)
                .with_header(header("Content-Type", "text/plain; charset=utf-8"))
                .with_header(header("Content-Disposition", &format!("attachment; filename=\"{name}\"")))
                .with_header(header("Cache-Control", "no-store"))
                .with_header(header("Profile-Update-Interval", "24")),
        ),
        None => request.respond(tiny_http::Response::empty(404)),
    };
}

fn serve(server: tiny_http::Server, dir: PathBuf, token: String, until: Option<Instant>) {
    loop {
        let request = match until {
            None => server.recv().ok(),
            Some(t) => match t.checked_duration_since(Instant::now()) {
                None => return, // the share has expired: drop the server, the port closes
                Some(left) => server.recv_timeout(left).ok().flatten(),
            },
        };
        let Some(request) = request else { continue };
        let name = resolve(request.url(), &token).map(str::to_owned);
        let body = match (&name, request.method()) {
            (Some(n), tiny_http::Method::Get | tiny_http::Method::Head) => fs::read(dir.join(n)).ok(),
            _ => None,
        };
        respond(request, body, name.as_deref().unwrap_or(""));
    }
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn check_name(name: &str) -> Result<(), String> {
    FILES.contains(&name).then_some(()).ok_or_else(|| format!("unknown file {name}"))
}

/// The address this computer uses on the local network. Connecting a UDP socket sends no packet;
/// it only asks the system which card it would use.
fn lan_ip() -> Result<Ipv4Addr, String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.connect("192.0.2.1:9").map_err(|e| e.to_string())?;
    match socket.local_addr().map_err(|e| e.to_string())?.ip() {
        IpAddr::V4(ip) if ip.is_private() => Ok(ip),
        IpAddr::V4(ip) if is_tun(ip) => Err("tun".into()),
        _ => Err("no-lan".into()),
    }
}

/// 198.18.0.0/15: the range proxy apps give their TUN card
fn is_tun(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 198 && (ip.octets()[1] & 0xfe) == 18
}

/// Save a config and return the loopback address a proxy app on this computer can import it from.
#[tauri::command]
fn publish(state: tauri::State<Local>, name: String, text: String) -> Result<String, String> {
    check_name(&name)?;
    write_private(&state.dir.join(&name), &text)?;
    Ok(format!("http://127.0.0.1:{}/{}/{}", state.port, state.token, name))
}

#[derive(Serialize)]
struct Share {
    url: String,
    seconds: u64,
}

/// Offer one config to a phone on the same network: a fresh port and secret, gone after five minutes.
#[tauri::command]
fn share_lan(state: tauri::State<Local>, name: String, text: String) -> Result<Share, String> {
    check_name(&name)?;
    let ip = lan_ip()?;
    let dir = state.dir.join(format!("share-{}", random_token()?));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    write_private(&dir.join(&name), &text)?;
    let token = random_token()?;
    let server = tiny_http::Server::http(SocketAddr::new(IpAddr::V4(ip), 0)).map_err(|e| e.to_string())?;
    let port = server.server_addr().to_ip().map(|a| a.port()).ok_or("no port")?;
    let url = format!("http://{ip}:{port}/{token}/{name}");
    thread::spawn(move || {
        serve(server, dir.clone(), token, Some(Instant::now() + LAN_SHARE));
        let _ = fs::remove_dir_all(dir);
    });
    Ok(Share { url, seconds: LAN_SHARE.as_secs() })
}

/// Only web addresses can be fetched as a subscription.
fn check_sub_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://") || url.starts_with("http://") {
        Ok(())
    } else {
        Err("bad-url".into())
    }
}

/// Download a subscription for the generator page, which cannot: most providers send no CORS headers.
/// The User-Agent asks for the Clash format, the one the page reads. The text goes back to the page only.
/// Errors are codes the page puts in its own language ("bad-url", "too-large", "http-404"), or the
/// network error itself.
#[tauri::command]
async fn fetch_subscription(url: String) -> Result<String, String> {
    let url = url.trim();
    check_sub_url(url)?;
    let _ = rustls::crypto::ring::default_provider().install_default(); // the updater may have installed it already
    let client = reqwest::Client::builder()
        .user_agent("clash.meta")
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let mut res = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("http-{}", res.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > SUB_MAX {
            return Err("too-large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Open a proxy app's import link, or a web page in the browser.
#[tauri::command]
fn open_link(url: String) -> Result<(), String> {
    if !LINK_SCHEMES.iter().any(|s| url.starts_with(s)) {
        return Err("this kind of link is not allowed".into());
    }
    open::that(url).map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct KsStatus {
    on: bool,
    since: Option<String>,
    os: &'static str,
    recover: String,
    /// the guard's last result, when the guard is installed: {"time","ok","action","detail"}
    guard: Option<serde_json::Value>,
    /// the guard's last automatic leak test: {"time","why","blocked","out"}
    selftest: Option<serde_json::Value>,
    /// on, off and pause run through the helper, without a password prompt
    helper: bool,
    /// the policy file: the options every "on" adds (trusted-lan, any-tun, allow-vpn, tun; block-services on Windows)
    policy: std::collections::BTreeMap<String, String>,
    /// the networks where the LAN stays open with trusted-lan
    networks: Vec<killswitch::Network>,
    /// "lan" or "nolan": which rule set is up now (Linux and macOS)
    profile: Option<String>,
    /// the policy keys this system takes
    policy_keys: &'static [&'static str],
}

/// On or off, from the marker the scripts keep: no administrator rights needed
#[tauri::command]
fn ks_status(app: tauri::AppHandle, lang: Option<String>) -> KsStatus {
    if alert::set_lang(lang.as_deref()) {
        // kept for a start at login, when no page has said yet
        if let (Ok(dir), Some(l)) = (app.path().app_data_dir(), lang.as_deref()) {
            let _ = fs::create_dir_all(&dir).and_then(|_| fs::write(dir.join("lang"), l));
        }
    }
    let os = killswitch::this_os();
    let since = fs::read_to_string(killswitch::marker(os)).ok().map(|s| s.trim().to_string());
    let recover = match os {
        killswitch::Os::Windows => "powershell -ExecutionPolicy Bypass -Command \"Get-NetFirewallRule -Group Airtight | Remove-NetFirewallRule\"  (as administrator)",
        killswitch::Os::MacOs => "sudo pfctl -a com.apple/250.Airtight -F all",
        killswitch::Os::Linux => "sudo nft delete table inet airtight",
    };
    KsStatus {
        on: since.is_some(),
        since,
        os: match os { killswitch::Os::Windows => "windows", killswitch::Os::MacOs => "macos", killswitch::Os::Linux => "linux" },
        recover: recover.into(),
        guard: fs::read_to_string(killswitch::guard_file(os)).ok().and_then(|t| serde_json::from_str(&t).ok()),
        selftest: fs::read_to_string(killswitch::selftest_file(os)).ok().and_then(|t| serde_json::from_str(&t).ok()),
        helper: killswitch::helper_ready(os),
        policy: killswitch::read_policy(os),
        networks: killswitch::networks(os),
        profile: killswitch::profile(os),
        policy_keys: killswitch::policy_keys(os),
    }
}

/// Change one key of the policy file (administrator rights; refreshes the rules when protection is on)
#[tauri::command]
async fn ks_policy(app: tauri::AppHandle, key: String, value: String, lang: String) -> Result<killswitch::Outcome, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || killswitch::set_policy(&dir, &key, &value, &lang))
        .await
        .map_err(|e| e.to_string())?
}

/// The services that run as SYSTEM and the block list, for the Protect page (Windows only; no administrator rights)
#[tauri::command]
async fn ks_services(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || killswitch::services(&dir))
        .await
        .map_err(|e| e.to_string())?
}

/// Turn the kill switch on or off, pause it, or diagnose: asks the system for administrator rights
#[tauri::command]
async fn ks_run(app: tauri::AppHandle, action: String, lang: String, no_core_direct: bool) -> Result<killswitch::Outcome, String> {
    let action = killswitch::Action::parse(&action).ok_or("unknown action")?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || killswitch::run(&dir, action, &lang, no_core_direct))
        .await
        .map_err(|e| e.to_string())?
}

fn start_local(dir: PathBuf) -> Result<Local, String> {
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    // shares left over from a run that was closed before they expired
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with("share-") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    // The secret stays the same between runs, so a proxy app can keep updating from the same address
    let token_file = dir.join("token");
    let token = match fs::read_to_string(&token_file) {
        Ok(t) if t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()) => t,
        _ => {
            let t = random_token()?;
            write_private(&token_file, &t)?;
            t
        }
    };
    let server = PORTS
        .chain([0])
        .find_map(|p| tiny_http::Server::http(("127.0.0.1", p)).ok())
        .ok_or("could not open a local port")?;
    let port = server.server_addr().to_ip().map(|a| a.port()).ok_or("no port")?;
    let (d, t) = (dir.clone(), token.clone());
    thread::spawn(move || serve(server, d, t, None));
    Ok(Local { dir, token, port })
}

/// WebView2 skips WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS when the app passes its own arguments, and wry always
/// does, so WebDriver's debugging port never opens. Debug builds only: the arguments wry would have used, plus
/// that variable's. A release build never reads it.
#[cfg(any(test, all(windows, debug_assertions)))]
fn webview2_test_args(env: Option<String>) -> Option<String> {
    let extra = env?.trim().to_string();
    (!extra.is_empty()).then(|| format!("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection {extra}"))
}

/// The window's background, the page's own (app/ui/index.html) for the system's theme
fn set_background(window: &tauri::WebviewWindow, theme: Option<tauri::Theme>) {
    let color = match theme {
        Some(tauri::Theme::Dark) => tauri::window::Color(0x0E, 0x17, 0x20, 255),
        _ => tauri::window::Color(0xE6, 0xEC, 0xF0, 255),
    };
    let _ = window.set_background_color(Some(color));
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            // the window is made here, not from the config alone, so a debug build on Windows can be driven by
            // Edge WebDriver (tests/ui/app_window.mjs); a release build makes exactly the configured window
            let cfg = app.config().app.windows.first().cloned().ok_or("no window in tauri.conf.json")?;
            #[allow(unused_mut)]
            let mut window = tauri::WebviewWindowBuilder::from_config(app.handle(), &cfg)?;
            #[cfg(all(windows, debug_assertions))]
            if let Some(args) = webview2_test_args(std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").ok()) {
                window = window.additional_browser_args(&args);
            }
            // made hidden, its background set to the page's for the system's theme (no white flash before a dark page
            // paints), then shown; started at login (the tray choice): no window until the tray icon is clicked
            let window = window.visible(false).build()?;
            set_background(&window, window.theme().ok());
            if !bg::started_in_background() {
                window.show()?;
            }
            let dir = app.path().app_data_dir()?.join("served");
            app.manage(start_local(dir)?);
            // a system notification when the guard's automatic leak test finds a way out
            app.handle().plugin(tauri_plugin_notification::init())?;
            alert::watch(app.handle().clone());
            // the language the page last said, for the tray and the notification before any page has loaded
            if let Ok(l) = fs::read_to_string(app.path().app_data_dir()?.join("lang")) {
                alert::set_lang(Some(l.trim()));
            }
            if bg::started_in_background() || bg::is_on(app.handle()) {
                // no tray on this desktop is no reason not to start: the window and the notifications still work
                if bg::tray(app.handle()).is_err() {
                    bg::show_main(app.handle());
                }
            }
            // in-app updates only in a build that was given the updater's public key
            if update::pubkey(app.handle()).is_some() {
                app.handle().plugin(tauri_plugin_updater::Builder::new().build())?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            publish,
            share_lan,
            open_link,
            fetch_subscription,
            ks_status,
            ks_run,
            ks_policy,
            ks_services,
            update::check_update,
            update::install_update,
            bg::bg_status,
            bg::bg_set
        ])
        // with the tray choice on, closing the window hides it; the app keeps watching for leaks
        .on_window_event(|w, e| match e {
            tauri::WindowEvent::CloseRequested { api, .. } if bg::is_on(w.app_handle()) => {
                api.prevent_close();
                let _ = w.hide();
            }
            // and again when the system's theme changes (what shows while the window is resized)
            tauri::WindowEvent::ThemeChanged(theme) => {
                if let Some(window) = w.app_handle().get_webview_window(w.label()) {
                    set_background(&window, Some(*theme));
                }
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("error while building Airtight")
        .run(|_app, _e| {
            // macOS: a click on the Dock icon brings the hidden window back
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _e {
                bg::show_main(_app);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webview2_test_args_keep_wry_defaults() {
        assert_eq!(webview2_test_args(None), None);
        assert_eq!(webview2_test_args(Some("  ".into())), None);
        assert_eq!(
            webview2_test_args(Some("--remote-debugging-port=0".into())).as_deref(),
            Some("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port=0")
        );
    }
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn get(port: u16, path: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "GET {path} HTTP/1.0\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn only_the_right_secret_and_known_files_resolve() {
        let t = "0123456789abcdef0123456789abcdef";
        assert_eq!(resolve(&format!("/{t}/airtight.yaml"), t), Some("airtight.yaml"));
        assert_eq!(resolve(&format!("/{t}/airtight.conf?x=1"), t), Some("airtight.conf"));
        assert_eq!(resolve("/airtight.yaml", t), None);
        assert_eq!(resolve("/ffff456789abcdef0123456789abcdef/airtight.yaml", t), None);
        assert_eq!(resolve(&format!("/{t}/token"), t), None);
        assert_eq!(resolve(&format!("/{t}/../token"), t), None);
        assert_eq!(resolve(&format!("/{t}/share-x/airtight.yaml"), t), None);
        assert_eq!(resolve(&format!("/{t}"), t), None);
    }

    #[test]
    fn the_local_server_serves_a_published_config_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("airtight-test-{}", random_token().unwrap()));
        let local = start_local(dir.clone()).unwrap();
        write_private(&local.dir.join("airtight.yaml"), "mode: rule\n").unwrap();
        let ok = get(local.port, &format!("/{}/airtight.yaml", local.token));
        assert!(ok.starts_with("HTTP/1.0 200") || ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.ends_with("mode: rule\n"));
        for path in ["/", "/airtight.yaml", "/wrong/airtight.yaml", &format!("/{}/token", local.token),
                     &format!("/{}/airtight.conf", local.token)] {
            assert!(get(local.port, path).contains(" 404 "), "{path} should be 404");
        }
        // the same secret after a restart, so the address a proxy app saved keeps working
        assert_eq!(fs::read_to_string(dir.join("token")).unwrap(), local.token);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn links_and_file_names_are_restricted() {
        assert!(open_link("file:///etc/passwd".into()).is_err());
        assert!(open_link("javascript:alert(1)".into()).is_err());
        assert!(check_name("airtight.yaml").is_ok());
        assert!(check_name("../../.ssh/authorized_keys").is_err());
        assert!(check_name("airtight.json").is_ok());
        assert!(open_link("sing-box-evil:x".into()).is_err());
        assert!(check_sub_url("https://example.com/sub?token=x").is_ok());
        for bad in ["file:///etc/passwd", "ftp://example.com/sub", "javascript:x", "example.com/sub"] {
            assert!(check_sub_url(bad).is_err(), "{bad}");
        }
        assert!(is_tun(Ipv4Addr::new(198, 18, 0, 1)) && !is_tun(Ipv4Addr::new(192, 168, 1, 2)));
    }
}
