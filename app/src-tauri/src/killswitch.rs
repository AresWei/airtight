//! The kill switch from the app: on, off, a short pause, and the diagnosis.
//!
//! The three kill switch scripts are compiled into the app. To run one, the app writes it to its data
//! folder and asks the system for administrator rights (UAC on Windows, the password dialog on macOS,
//! polkit on Linux). The elevated shell first checks the file's SHA-256 against the copy compiled in,
//! so a script changed on disk is never run as administrator.
//! Reading whether it is on needs no rights: the scripts keep a world-readable marker.
//!
//! When the helper is installed for this user (off by default: `helper-install --user NAME` /
//! `InstallHelper -User NAME`), on, off and pause run without a password prompt: through sudo on
//! macOS and Linux, through the helper's scheduled tasks on Windows. The app uses the helper only
//! when the installed copy is byte for byte the script compiled into the app.
//!
//! The policy file (`policy` in the state folder, root-owned, world-readable) holds the options every
//! "on" adds: trusted networks only, another VPN's servers, any TUN card. The app reads it directly and
//! changes it with administrator rights (never through the helper); trusting or forgetting the current
//! network goes through the helper when there is one.
//!
//! On Windows the Protect page also lists the services that run as SYSTEM (`Services`, the one command the script
//! runs without administrator rights, so the app runs it as the user, without a prompt) and blocks the ones the user
//! ticks through the policy key `block-services`.

use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

pub const LINUX: &[u8] = include_bytes!("../../../killswitch/linux/airtight.sh");
pub const MACOS: &[u8] = include_bytes!("../../../killswitch/macos/airtight.sh");
pub const WINDOWS: &[u8] = include_bytes!("../../../killswitch/windows/airtight.ps1");
pub const PAUSE_SECONDS: u32 = 120;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Os {
    Linux,
    MacOs,
    Windows,
}

pub const fn this_os() -> Os {
    if cfg!(target_os = "windows") {
        Os::Windows
    } else if cfg!(target_os = "macos") {
        Os::MacOs
    } else {
        Os::Linux
    }
}

pub fn script(os: Os) -> (&'static [u8], &'static str) {
    match os {
        Os::Linux => (LINUX, "airtight-linux.sh"),
        Os::MacOs => (MACOS, "airtight-macos.sh"),
        Os::Windows => (WINDOWS, "airtight-windows.ps1"),
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The folder where the scripts keep their world-readable state
pub fn state_dir(os: Os) -> std::path::PathBuf {
    match os {
        Os::Linux => "/etc/airtight".into(),
        Os::MacOs => "/Library/Application Support/Airtight".into(),
        Os::Windows => Path::new(&std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("Airtight"),
    }
}

/// Where the scripts keep the on/off marker
pub fn marker(os: Os) -> std::path::PathBuf {
    state_dir(os).join("active")
}

/// The guard's last result: {"time","ok","action","detail"}
pub fn guard_file(os: Os) -> std::path::PathBuf {
    state_dir(os).join("guard.json")
}

/// The guard's last automatic leak test, after a network change or a wake: {"time","why","blocked","out"}
pub fn selftest_file(os: Os) -> std::path::PathBuf {
    state_dir(os).join("selftest.json")
}

/// The copy of the script that the helper runs (installed by helper-install)
pub fn helper_copy(os: Os) -> std::path::PathBuf {
    match os {
        Os::Linux => "/usr/local/sbin/airtight".into(),
        Os::MacOs => "/Library/Application Support/Airtight/bin/airtight.sh".into(),
        Os::Windows => Path::new(&std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()))
            .join("Airtight")
            .join("airtight.ps1"),
    }
}

/// What the helper may run: the same fixed commands the scripts allow, nothing else
pub fn helper_args(os: Os, action: Action, no_core_direct: bool) -> Option<Vec<String>> {
    match action {
        // read-only checks, and installing the guard: always with the password prompt, never through the helper
        Action::Doctor | Action::Selftest | Action::InstallGuard => None,
        _ if os == Os::Windows => Some(vec![match (action, no_core_direct) {
            (Action::Up, false) => "Up",
            (Action::Up, true) => "UpNoCoreDirect",
            (Action::Down, _) => "Down",
            (Action::Pause, _) => "Pause",
            (Action::Refresh, _) => "Refresh",
            (Action::Trust, _) => "Trust",
            (Action::Untrust, _) => "Untrust",
            (Action::Doctor | Action::Selftest | Action::InstallGuard, _) => return None,
        }
        .into()]),
        _ => Some(args(os, action, no_core_direct)),
    }
}

/// The helper is there and runs exactly the script compiled into the app
pub fn helper_ready(os: Os) -> bool {
    if !state_dir(os).join("helper.json").exists() {
        return false;
    }
    let copy = helper_copy(os);
    match fs::read(&copy) {
        Ok(bytes) => bytes == script(os).0 && owned_by_root(&copy),
        Err(_) => false,
    }
}

#[cfg(unix)]
fn owned_by_root(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(p).map(|m| m.uid() == 0 && m.mode() & 0o022 == 0 && !m.file_type().is_symlink()).unwrap_or(false)
}

#[cfg(not(unix))]
fn owned_by_root(_: &Path) -> bool {
    true // Program Files: only administrators can write there
}

/// The program and arguments that run a helper command
pub fn helper_command(os: Os, hargs: &[String]) -> (String, Vec<String>) {
    match os {
        Os::Windows => {
            let name = hargs.first().map(String::as_str).unwrap_or("Status");
            // Start the task, wait until this run has finished, and pass on its result
            let ps = format!(
                "$ErrorActionPreference = 'Stop'; $p = '\\Airtight\\'; $n = {n}; $t0 = (Get-Date).AddSeconds(-2)\n\
                 try {{ Start-ScheduledTask -TaskPath $p -TaskName $n }} catch {{ exit 125 }}\n\
                 $end = (Get-Date).AddSeconds(300)\n\
                 while ((Get-Date) -lt $end) {{\n\
                   Start-Sleep -Milliseconds 250\n\
                   $i = Get-ScheduledTaskInfo -TaskPath $p -TaskName $n\n\
                   if ($i.LastRunTime -ge $t0 -and (Get-ScheduledTask -TaskPath $p -TaskName $n).State -ne 'Running') {{ exit [int]$i.LastTaskResult }}\n\
                 }}\n\
                 exit 124",
                n = ps_quote(name)
            );
            (powershell(), vec!["-NoProfile".into(), "-NonInteractive".into(), "-WindowStyle".into(), "Hidden".into(), "-Command".into(), ps])
        }
        _ => {
            let mut v = vec!["-n".into(), helper_copy(os).to_string_lossy().to_string()];
            v.extend(hargs.iter().cloned());
            ("/usr/bin/sudo".into(), v)
        }
    }
}

/// Run through the helper. None when the helper is not there or refuses: the caller asks for rights instead.
fn run_helper(os: Os, action: Action, no_core_direct: bool) -> Option<Outcome> {
    let hargs = helper_args(os, action, no_core_direct)?;
    if !helper_ready(os) {
        return None;
    }
    let (program, argv) = helper_command(os, &hargs);
    if os != Os::Windows {
        // sudo -l: is exactly this command allowed for us, without a password?
        let mut probe = vec!["-n".to_string(), "-l".to_string()];
        probe.extend(argv[1..].iter().cloned());
        if !Command::new(&program).args(&probe).output().map(|o| o.status.success()).unwrap_or(false) {
            return None;
        }
    }
    let result = new_command(os, &program, &argv).output().ok()?;
    let mut output = String::from_utf8_lossy(&result.stdout).to_string();
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    if os == Os::Windows {
        // 125: the task could not be started (not the helper's user, or no such task): ask for rights instead
        if result.status.code() == Some(125) {
            return None;
        }
        let name = hargs.first().cloned().unwrap_or_default();
        output = fs::read_to_string(state_dir(os).join(format!("helper-{name}.txt"))).unwrap_or_default().trim_start_matches('\u{feff}').to_string();
    }
    if !result.status.success() && !stderr.trim().is_empty() {
        output.push_str(&stderr);
    }
    Some(Outcome { ok: result.status.success(), cancelled: false, output: output.trim().to_string(), helper: true })
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Action {
    Up,
    Down,
    Pause,
    Doctor,
    /// with the switch on, try to leave around the TUN and count what gets out (changes nothing)
    Selftest,
    /// rebuild the rules with the saved options and the policy (after a policy change)
    Refresh,
    /// trust the network this computer is on now: the LAN opens here (with trusted-lan)
    Trust,
    /// forget the network this computer is on now
    Untrust,
    /// install the guard again, so its copy of the script is the app's (after an update)
    InstallGuard,
}

impl Action {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "up" => Self::Up,
            "down" => Self::Down,
            "pause" => Self::Pause,
            "doctor" => Self::Doctor,
            "selftest" => Self::Selftest,
            "refresh" => Self::Refresh,
            "trust" => Self::Trust,
            "untrust" => Self::Untrust,
            "installguard" => Self::InstallGuard,
            _ => return None,
        })
    }
}

/// The script's own arguments
pub fn args(os: Os, action: Action, no_core_direct: bool) -> Vec<String> {
    let w = os == Os::Windows;
    let mut v: Vec<String> = match action {
        Action::Up if w => vec!["Up".into(), "-Config".into(), "auto".into()],
        Action::Up => vec!["up".into(), "--config".into(), "auto".into()],
        Action::Down => vec![if w { "Down" } else { "down" }.into()],
        Action::Pause if w => vec!["Pause".into(), "-Seconds".into(), PAUSE_SECONDS.to_string()],
        Action::Pause => vec!["pause".into(), PAUSE_SECONDS.to_string()],
        Action::Doctor => vec![if w { "Doctor" } else { "doctor" }.into()],
        Action::Selftest => vec![if w { "Selftest" } else { "selftest" }.into()],
        Action::Refresh => vec![if w { "Refresh" } else { "refresh" }.into()],
        Action::Trust => vec![if w { "Trust" } else { "trust" }.into()],
        Action::Untrust => vec![if w { "Untrust" } else { "untrust" }.into()],
        Action::InstallGuard => vec![if w { "InstallGuard" } else { "guard-install" }.into()],
    };
    if action == Action::Up && no_core_direct {
        v.push(if w { "-NoCoreDirect" } else { "--no-core-direct" }.into());
    }
    v
}

/// The keys the policy file takes on this system
pub fn policy_keys(os: Os) -> &'static [&'static str] {
    match os {
        Os::Windows => &["trusted-lan", "allow-vpn", "block-services"],
        _ => &["trusted-lan", "any-tun", "allow-vpn", "tun"],
    }
}

/// The script's arguments that set one policy key. An empty value or "off" removes the key.
/// The script validates strictly; this keeps anything odd from reaching it at all.
pub fn policy_args(os: Os, key: &str, value: &str) -> Result<Vec<String>, String> {
    if !policy_keys(os).contains(&key) {
        return Err(format!("unknown policy key: {key}"));
    }
    let value = value.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
    let switch = matches!(key, "trusted-lan" | "any-tun");
    if switch && !matches!(value.as_str(), "on" | "off" | "") {
        return Err(format!("{key} takes on or off"));
    }
    if key == "block-services" {
        if value != "off" && (value.len() > 8192 || !value.split(' ').filter(|t| !t.is_empty()).all(is_service_name)) {
            return Err(format!("{key}: only Windows service names, separated by spaces"));
        }
    } else {
        let list_ok = |c: char| c.is_ascii_alphanumeric() || ".:-_/ ".contains(c);
        if !switch && (value.len() > 2048 || !value.chars().all(list_ok)) {
            return Err(format!("{key}: only host names, addresses and networks, separated by spaces"));
        }
    }
    Ok(if os == Os::Windows {
        vec!["Policy".into(), "-Key".into(), key.into(), "-Value".into(), value, "-Apply".into()]
    } else {
        vec!["policy".into(), "set".into(), key.into(), value, "--apply".into()]
    })
}

/// A name -BlockServices takes, as the script's Test-ServiceName has it: letters, digits and _ . $ -, not starting
/// with . $ or -, at most 256 characters, and never "Any" (a firewall rule reads that as no filter)
pub fn is_service_name(s: &str) -> bool {
    let mut it = s.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphanumeric() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || "_.$-".contains(c))
        && s.len() <= 256
        && !s.eq_ignore_ascii_case("any")
}

/// Windows PowerShell by its full path, not whatever "powershell.exe" the search path finds first
pub fn windows_powershell(system_root: Option<String>) -> String {
    let root = system_root.filter(|r| !r.trim().is_empty()).unwrap_or_else(|| r"C:\Windows".into());
    format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", root.trim_end_matches('\\'))
}

/// How the app runs `Services`: as the user, no prompt and no hash check (nothing runs with more rights than the app's)
pub fn services_command(path: &str) -> (String, Vec<String>) {
    let argv = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path, "Services"];
    (powershell(), argv.iter().map(|a| a.to_string()).collect())
}

/// Windows PowerShell on this computer
pub fn powershell() -> String {
    windows_powershell(std::env::var("SystemRoot").ok())
}

/// How every program the kill switch needs is started: with its arguments as they are (never through a shell), and on
/// Windows without a window and without PSModulePath. One inherited from PowerShell 7 (the app started from pwsh) makes
/// Windows PowerShell load 7's modules and fail (Get-AuthenticodeSignature, the ScheduledTasks cmdlets), which would show
/// as no helper or a failed scan; without it, Windows PowerShell uses its own default paths.
pub fn new_command(os: Os, program: &str, argv: &[String]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(argv);
    if os == Os::Windows {
        cmd.env_remove("PSModulePath");
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// The report `Services` prints: one line of JSON, the last line of its output
pub fn parse_services(text: &str) -> Result<serde_json::Value, String> {
    let line = text.trim_start_matches('\u{feff}').lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(line).map_err(|_| format!("Services printed no report: {}", text.trim()))?;
    if v["v"] != 1 || !v["services"].is_array() {
        return Err(format!("Services printed another report: {line}"));
    }
    Ok(v)
}

/// The services that run as SYSTEM, for the Protect page (Windows only)
pub fn services(dir: &Path) -> Result<serde_json::Value, String> {
    if this_os() != Os::Windows {
        return Err("Windows only".into());
    }
    static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = dir.join("killswitch");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    // a file per run, so two scans at once, or an elevated run of the other file, never write over one being read
    let n = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = dir.join(format!("airtight-windows-services-{}-{n}.ps1", std::process::id()));
    fs::write(&path, WINDOWS).map_err(|e| e.to_string())?;
    let out = run_services(&path);
    let _ = fs::remove_file(&path);
    out
}

fn run_services(path: &Path) -> Result<serde_json::Value, String> {
    let (program, argv) = services_command(&path.to_string_lossy());
    let out = new_command(Os::Windows, &program, &argv).output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!("{}\n{}", stdout.trim(), String::from_utf8_lossy(&out.stderr).trim()).trim().to_string());
    }
    parse_services(&stdout)
}

/// The policy file as key -> value, when the script would trust it (root-owned, not writable by others).
/// Lines that are not key=value with a known key are left out, as the scripts leave them out.
pub fn read_policy(os: Os) -> std::collections::BTreeMap<String, String> {
    let path = state_dir(os).join("policy");
    let mut map = std::collections::BTreeMap::new();
    if !owned_by_root(&path) {
        return map;
    }
    for line in fs::read_to_string(&path).unwrap_or_default().trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if policy_keys(os).contains(&k) && !v.is_empty() {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

#[derive(serde::Serialize, PartialEq, Debug)]
pub struct Network {
    /// the gateway's MAC address: how the scripts tell one network from another
    pub mac: String,
    pub label: String,
}

/// The trusted networks, one "MAC [label]" a line
pub fn parse_networks(text: &str) -> Vec<Network> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut it = l.splitn(2, char::is_whitespace);
            let mac = it.next()?.to_lowercase();
            let hex = mac.split([':', '-']).collect::<Vec<_>>();
            (hex.len() == 6 && hex.iter().all(|h| h.len() == 2 && h.chars().all(|c| c.is_ascii_hexdigit())))
                .then(|| Network { mac: hex.join(":"), label: it.next().unwrap_or("").trim().to_string() })
        })
        .collect()
}

pub fn networks(os: Os) -> Vec<Network> {
    let path = state_dir(os).join("trusted-networks");
    if !owned_by_root(&path) {
        return vec![];
    }
    parse_networks(&fs::read_to_string(path).unwrap_or_default())
}

/// Which rule set is up now with trusted-lan: "lan" or "nolan" (not readable on Windows)
pub fn profile(os: Os) -> Option<String> {
    let p = fs::read_to_string(state_dir(os).join("profile")).ok()?;
    let p = p.trim();
    matches!(p, "lan" | "nolan").then(|| p.to_string())
}

/// Single-quote for sh: 'it'\''s'
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Single-quote for PowerShell: 'it''s'
/// "-Name": a PowerShell parameter name, safe to write unquoted
pub fn is_ps_param(s: &str) -> bool {
    s.len() > 1 && s.starts_with('-') && s[1..].chars().all(|c| c.is_ascii_alphabetic())
}

pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The sh command run as root: check the script's hash, then run it. $0 is the script.
fn sh_verified(os: Os, hash: &str) -> String {
    let sum = if os == Os::MacOs { "shasum -a 256" } else { "sha256sum" };
    format!(
        r#"[ "$({sum} "$0" | cut -d' ' -f1)" = {hash} ] || {{ echo 'Airtight: the kill switch script on disk differs from the one in the app; refusing to run it.'; exit 90; }}; exec /bin/bash "$0" "$@""#
    )
}

/// The program and arguments that run the script with administrator rights.
/// On Windows, `out` is the file the elevated PowerShell writes its output to.
pub fn elevated(os: Os, path: &str, hash: &str, lang: &str, args: &[String], out: &str) -> (String, Vec<String>) {
    let lang = if lang == "zh" { "zh" } else { "en" };
    let _ = out;
    match os {
        Os::Linux => {
            let mut v = vec!["env".into(), format!("AIRTIGHT_LANG={lang}"), "/bin/bash".into(), "-c".into(), sh_verified(os, hash), path.into()];
            v.extend(args.iter().cloned());
            ("pkexec".into(), v)
        }
        Os::MacOs => {
            let cmd = mac_shell(path, hash, lang, args);
            let applescript = format!(
                "do shell script \"{}\" with administrator privileges",
                cmd.replace('\\', "\\\\").replace('"', "\\\"")
            );
            ("/usr/bin/osascript".into(), vec!["-e".into(), applescript])
        }
        Os::Windows => {
            let inner = win_inner(path, hash, lang, args, out);
            let outer = format!(
                "$p = Start-Process -FilePath {} -Verb RunAs -Wait -PassThru -WindowStyle Hidden \
                 -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{}'; exit $p.ExitCode",
                ps_quote(&powershell()),
                encode_ps(&inner)
            );
            (powershell(), vec!["-NoProfile".into(), "-NonInteractive".into(), "-WindowStyle".into(), "Hidden".into(), "-Command".into(), outer])
        }
    }
}

/// The sh command line macOS runs as root (inside "do shell script")
pub fn mac_shell(path: &str, hash: &str, lang: &str, args: &[String]) -> String {
    let mut cmd = format!("AIRTIGHT_LANG={lang} /bin/bash -c {} {}", sh_quote(&sh_verified(Os::MacOs, hash)), sh_quote(path));
    for a in args {
        cmd.push(' ');
        cmd.push_str(&sh_quote(a));
    }
    cmd.push_str(" 2>&1");
    cmd
}

/// The PowerShell script Windows runs as administrator. AIRTIGHT_SHA: the hash checked here, which InstallGuard and
/// InstallHelper require of the bytes they copy (they read the file again, and its folder is the user's)
pub fn win_inner(path: &str, hash: &str, lang: &str, args: &[String], out: &str) -> String {
    // A quoted '-Config' reaches the script as a value, never as a parameter name, so names go in bare.
    // Only "-" and letters are let through bare; everything else is quoted.
    let call = args
        .iter()
        .map(|a| if is_ps_param(a) { a.clone() } else { ps_quote(a) })
        .collect::<Vec<_>>()
        .join(" ");
    format!(
                "$ErrorActionPreference = 'Stop'; $env:AIRTIGHT_LANG = '{lang}'; $env:AIRTIGHT_SHA = '{h}'; $s = {}; $o = {}\n\
                 try {{\n\
                   if ((Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash -ne '{h}') {{\n\
                     'Airtight: the kill switch script on disk differs from the one in the app; refusing to run it.' | Out-File -LiteralPath $o -Encoding utf8; exit 90 }}\n\
                   & $s {call} *>&1 | Out-File -LiteralPath $o -Encoding utf8; exit 0\n\
                 }} catch {{ ($_ | Out-String) | Out-File -LiteralPath $o -Append -Encoding utf8; exit 1 }}",
        ps_quote(path),
        ps_quote(out),
        h = hash.to_uppercase()
    )
}

/// -EncodedCommand takes base64 of UTF-16LE
#[cfg(windows)]
fn encode_ps(s: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(not(windows))]
fn encode_ps(s: &str) -> String {
    // only built for the tests off Windows: the same encoding, without the dependency
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

#[derive(serde::Serialize)]
pub struct Outcome {
    pub ok: bool,
    pub cancelled: bool,
    pub output: String,
    /// run by the helper, without a password prompt
    pub helper: bool,
}

/// Write the script, run it elevated and collect what it printed.
pub fn run(dir: &Path, action: Action, lang: &str, no_core_direct: bool) -> Result<Outcome, String> {
    let os = this_os();
    if let Some(outcome) = run_helper(os, action, no_core_direct) {
        return Ok(outcome);
    }
    run_elevated(dir, lang, &args(os, action, no_core_direct))
}

/// Change one policy key (always with administrator rights: the helper may not change the policy),
/// then, when protection is on, rebuild the rules so the change holds now and not only from the next "on".
pub fn set_policy(dir: &Path, key: &str, value: &str, lang: &str) -> Result<Outcome, String> {
    let os = this_os();
    // --apply / -Apply: the script saves the policy and, when protection is on, refreshes in the same
    // elevated run, so a change asks for the password once.
    run_elevated(dir, lang, &policy_args(os, key, value)?)
}

fn run_elevated(dir: &Path, lang: &str, script_args: &[String]) -> Result<Outcome, String> {
    let os = this_os();
    let (bytes, name) = script(os);
    let dir = dir.join("killswitch");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(name);
    fs::write(&path, bytes).map_err(|e| e.to_string())?;
    let out = dir.join("output.txt");
    let _ = fs::remove_file(&out);
    let (program, argv) = elevated(
        os,
        &path.to_string_lossy(),
        &sha256(bytes),
        lang,
        script_args,
        &out.to_string_lossy(),
    );
    let result = new_command(os, &program, &argv).output().map_err(|e| match (os, e.kind()) {
        (Os::Linux, std::io::ErrorKind::NotFound) => "pkexec was not found: install polkit, or run the script in a terminal with sudo".to_string(),
        _ => e.to_string(),
    })?;
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    let mut output = String::from_utf8_lossy(&result.stdout).to_string();
    if os == Os::Windows {
        output = fs::read_to_string(&out).unwrap_or_default().trim_start_matches('\u{feff}').to_string();
        let _ = fs::remove_file(&out);
    }
    let code = result.status.code().unwrap_or(-1);
    let cancelled = match os {
        Os::Linux => code == 126 || code == 127 && output.is_empty(),
        Os::MacOs => stderr.contains("-128"),
        Os::Windows => output.is_empty() && stderr.to_lowercase().contains("cancel"),
    };
    if !result.status.success() && !stderr.trim().is_empty() && !cancelled {
        output.push_str(&stderr);
    }
    Ok(Outcome { ok: result.status.success(), cancelled, output: output.trim().to_string(), helper: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripts_are_the_repository_files() {
        // a fixed shell: under sudo (the helper) the caller's PATH must not choose it
        assert!(LINUX.starts_with(b"#!/bin/bash"));
        assert!(MACOS.starts_with(b"#!/bin/bash"));
        assert!(String::from_utf8_lossy(LINUX).contains("\nPATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n"));
        assert!(WINDOWS.starts_with(b"\xef\xbb\xbf"), "PowerShell 5.1 needs the BOM");
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn arguments_per_system() {
        assert_eq!(args(Os::Windows, Action::Up, true), ["Up", "-Config", "auto", "-NoCoreDirect"]);
        assert_eq!(args(Os::Linux, Action::Up, false), ["up", "--config", "auto"]);
        assert_eq!(args(Os::MacOs, Action::Pause, false), ["pause", "120"]);
        assert_eq!(args(Os::Windows, Action::Down, true), ["Down"]);
        assert_eq!(Action::parse("rm -rf"), None);
        assert_eq!(args(Os::Linux, Action::Trust, false), ["trust"]);
        assert_eq!(args(Os::Windows, Action::Untrust, true), ["Untrust"]);
        assert_eq!(args(Os::MacOs, Action::Refresh, false), ["refresh"]);
        assert_eq!(args(Os::Windows, Action::InstallGuard, true), ["InstallGuard"]);
        assert_eq!(args(Os::Linux, Action::InstallGuard, false), ["guard-install"]);
        assert_eq!(Action::parse("installguard"), Some(Action::InstallGuard));
        for os in [Os::Linux, Os::MacOs, Os::Windows] {
            assert_eq!(helper_args(os, Action::InstallGuard, false), None, "installing the guard always asks for rights");
        }
    }

    #[test]
    fn services_runs_as_the_user_and_reads_one_line_of_json() {
        let (p, a) = services_command(r"C:\Users\o'neil\AppData\a.ps1");
        assert!(p.ends_with(r"\System32\WindowsPowerShell\v1.0\powershell.exe"), "{p}");
        assert_eq!(windows_powershell(Some(r"D:\Win\".into())), r"D:\Win\System32\WindowsPowerShell\v1.0\powershell.exe");
        assert_eq!(windows_powershell(None), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        // every Windows PowerShell start drops PSModulePath; nothing else is touched, and other systems keep it
        let removed = |os| new_command(os, "x", &["a b".into()]).get_envs().map(|(k, v)| (k.to_string_lossy().to_string(), v.is_none())).collect::<Vec<_>>();
        assert_eq!(removed(Os::Windows), [("PSModulePath".to_string(), true)]);
        assert!(removed(Os::Linux).is_empty() && removed(Os::MacOs).is_empty());
        let c = new_command(Os::Windows, "x", &["a b".into(), "-c".into()]);
        assert_eq!(c.get_args().collect::<Vec<_>>(), ["a b", "-c"], "arguments as they are");
        assert_eq!(a, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", r"C:\Users\o'neil\AppData\a.ps1", "Services"]);
        assert!(!a.iter().any(|x| x.contains("RunAs")), "no elevation");
        let win = String::from_utf8_lossy(WINDOWS);
        assert!(win.contains("'Selftest', 'Services')]") && win.contains("if ($Action -ne 'Services' -and -not (Test-IsAdmin))"));
        let v = parse_services("\u{feff}WARNING: x\r\n{\"v\":1,\"on\":false,\"services\":[{\"name\":\"A\",\"display\":\"\\u66f4\"}]}\r\n\r\n").unwrap();
        assert_eq!(v["services"][0]["display"], "\u{66f4}");
        assert!(parse_services("").is_err());
        assert!(parse_services("{\"v\":2,\"services\":[]}").is_err());
        assert!(parse_services("{\"v\":1}").is_err());
    }

    #[test]
    fn policy_changes_are_checked_before_any_prompt() {
        assert_eq!(policy_args(Os::Linux, "trusted-lan", "on").unwrap(), ["policy", "set", "trusted-lan", "on", "--apply"]);
        assert_eq!(policy_args(Os::MacOs, "allow-vpn", " vpn.example.com,203.0.113.0/24 ").unwrap()[3], "vpn.example.com 203.0.113.0/24");
        assert_eq!(policy_args(Os::Windows, "allow-vpn", "").unwrap(), ["Policy", "-Key", "allow-vpn", "-Value", "", "-Apply"]);
        assert!(policy_args(Os::Windows, "tun", "wg0").is_err(), "Windows takes no tun key");
        assert!(policy_args(Os::Linux, "trusted-lan", "yes").is_err());
        assert!(policy_args(Os::Linux, "allow-vpn", "a;rm -rf /").is_err());
        assert!(policy_args(Os::Linux, "allow-vpn", "$(id)").is_err());
        assert!(policy_args(Os::Linux, "allow-vpn", "wg*").is_err(), "no globbing characters");
        assert!(policy_args(Os::Linux, "path", "/etc").is_err());
        // block-services: Windows service names only, the same as the script's Test-ServiceName
        assert_eq!(policy_args(Os::Windows, "block-services", "CoworkVMService, MSSQL$SQLEXPRESS a.b-c").unwrap(),
            ["Policy", "-Key", "block-services", "-Value", "CoworkVMService MSSQL$SQLEXPRESS a.b-c", "-Apply"]);
        assert_eq!(policy_args(Os::Windows, "block-services", "off").unwrap()[4], "off");
        assert_eq!(policy_args(Os::Windows, "block-services", "").unwrap()[4], "");
        for bad in ["Any", "any", "a;b", "-x", ".x", "$x", "a/b", "a\\b", "$(id)", "a'b", "Dienst-ä", "s".repeat(257).as_str()] {
            assert!(policy_args(Os::Windows, "block-services", bad).is_err(), "{bad} is not a service name");
        }
        assert!(policy_args(Os::Linux, "block-services", "Foo").is_err(), "a Windows key only");
        assert!(is_service_name(&"s".repeat(256)) && is_service_name("_x") && !is_service_name(""));
        assert!(String::from_utf8_lossy(WINDOWS).contains(&format!("Policy keys: {}", policy_keys(Os::Windows).join(", "))));
        // the keys are the scripts' own
        let unix = String::from_utf8_lossy(LINUX);
        assert!(unix.contains(&format!("POLICY_KEYS=\"{}\"", policy_keys(Os::Linux).join(" "))));
        assert!(String::from_utf8_lossy(MACOS).contains(&format!("POLICY_KEYS=\"{}\"", policy_keys(Os::MacOs).join(" "))));
    }

    #[test]
    fn trusted_networks_are_read_like_the_scripts_read_them() {
        let n = parse_networks("\u{feff}# list\nAA:bb:CC:00:11:22 Home wifi\n\nnot-a-mac x\n00-11-22-33-44-55\nzz:00:00:00:00:00\n");
        assert_eq!(n, [
            Network { mac: "aa:bb:cc:00:11:22".into(), label: "Home wifi".into() },
            Network { mac: "00:11:22:33:44:55".into(), label: "".into() },
        ]);
    }

    #[test]
    fn linux_checks_the_hash_before_running() {
        let (p, a) = elevated(Os::Linux, "/x/air'tight.sh", "abc", "zh", &["up".into()], "");
        assert_eq!(p, "pkexec");
        assert_eq!(a[1], "AIRTIGHT_LANG=zh");
        assert!(a[4].starts_with(r#"[ "$(sha256sum "$0" | cut -d' ' -f1)" = abc ]"#));
        assert_eq!(a[5], "/x/air'tight.sh", "the path is an argument, never parsed by a shell");
    }

    #[test]
    fn macos_quotes_for_both_shell_and_applescript() {
        let (_, a) = elevated(Os::MacOs, "/Users/a b/it's.sh", "abc", "en", &["up".into()], "");
        assert!(mac_shell("/p", "abc", "en", &["up".into()]).ends_with("'/p' 'up' 2>&1"));
        let script = &a[1];
        assert!(script.starts_with("do shell script \"AIRTIGHT_LANG=en /bin/bash -c "));
        assert!(script.ends_with("with administrator privileges"));
        assert!(script.contains(r"'/Users/a b/it'\\''s.sh'") || script.contains(r"'/Users/a b/it'\''s.sh'"));
        assert!(script.contains("shasum -a 256"));
        // every double quote inside the AppleScript string is escaped
        let body = &script["do shell script \"".len()..script.len() - "\" with administrator privileges".len()];
        assert!(!body.replace("\\\"", "").contains('"'));
    }

    #[test]
    fn windows_runs_an_encoded_elevated_command() {
        let (p, a) = elevated(Os::Windows, r"C:\Users\o'neil\a.ps1", "abc", "zh", &["Up".into()], r"C:\t\o.txt");
        assert_eq!(p, powershell());
        let outer = a.last().unwrap();
        assert!(outer.starts_with(&format!("$p = Start-Process -FilePath {} -Verb RunAs", ps_quote(&powershell()))), "{outer}");
        assert!(outer.contains("-Verb RunAs") && outer.contains("'-EncodedCommand'"));
        let b64 = outer.split("'-EncodedCommand','").nth(1).unwrap().split('\'').next().unwrap();
        assert!(b64.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)));
        assert_eq!(encode_ps("ab"), "YQBiAA==");
        assert_eq!(ps_quote(r"C:\Users\o'neil\a.ps1"), r"'C:\Users\o''neil\a.ps1'");
        assert!(is_ps_param("-Config") && is_ps_param("-Apply"));
        for a in ["-", "Up", "-a;b", "-a b", "-$(x)", "--apply", "-Key'"] {
            assert!(!is_ps_param(a), "{a} must stay quoted");
        }
        let inner = win_inner("C:\\a.ps1", "00", "en", &["Policy", "-Key", "allow-vpn", "-Value", "", "-Apply"].map(String::from), "o");
        assert!(inner.contains("& $s 'Policy' -Key 'allow-vpn' -Value '' -Apply"), "{inner}");
        assert!(inner.contains("$env:AIRTIGHT_SHA = '00';") && inner.contains("-ne '00'"), "the hash checked is the one InstallGuard requires");
    }

    #[test]
    fn the_helper_runs_only_its_fixed_commands() {
        // the same strings as the scripts' sudoers lines and task names
        let unix = include_str!("../../../killswitch/linux/airtight.sh");
        for (a, strict) in [(Action::Up, false), (Action::Up, true), (Action::Down, false), (Action::Pause, false)] {
            let h = helper_args(Os::Linux, a, strict).unwrap().join(" ");
            assert!(unix.contains(&format!("\"{h}\"")), "{h} is one of HELPER_CMDS");
        }
        assert_eq!(helper_args(Os::Linux, Action::Doctor, false), None);
        for os in [Os::Linux, Os::MacOs, Os::Windows] {
            assert_eq!(helper_args(os, Action::Selftest, false), None, "the self-test is never one of the helper's commands");
        }
        assert_eq!(Action::parse("selftest"), Some(Action::Selftest));
        assert_eq!(args(Os::Windows, Action::Selftest, true), ["Selftest"]);
        assert_eq!(args(Os::MacOs, Action::Selftest, false), ["selftest"]);
        let win = String::from_utf8_lossy(WINDOWS);
        for a in [Action::Refresh, Action::Trust, Action::Untrust] {
            let h = helper_args(Os::Linux, a, false).unwrap().join(" ");
            assert!(unix.contains(&format!("\"{h}\"")), "{h} is one of HELPER_CMDS");
            assert!(String::from_utf8_lossy(MACOS).contains(&format!("\"{h}\"")), "{h} is one of the macOS HELPER_CMDS");
        }
        for (a, strict, name) in [(Action::Up, false, "Up"), (Action::Up, true, "UpNoCoreDirect"), (Action::Down, false, "Down"), (Action::Pause, false, "Pause"), (Action::Refresh, false, "Refresh"), (Action::Trust, false, "Trust"), (Action::Untrust, false, "Untrust")] {
            assert_eq!(helper_args(Os::Windows, a, strict).unwrap(), [name]);
            assert!(win.contains(&format!("  {name} ")), "{name} is one of HelperTasks");
        }
        let (p, a) = helper_command(Os::MacOs, &["down".into()]);
        assert_eq!(p, "/usr/bin/sudo");
        assert_eq!(a, ["-n", "/Library/Application Support/Airtight/bin/airtight.sh", "down"], "one argument, never through a shell");
        let (p, a) = helper_command(Os::Windows, &["Up".into()]);
        assert_eq!(p, powershell());
        assert!(a.last().unwrap().contains("-TaskName $n") && a.last().unwrap().contains("$n = 'Up'"));
    }

    /// A stand-in script in a folder whose name has a space and a quote, and its hash
    fn fake(ext: &str, body: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("airtight ks's-{}-{}", std::process::id(), ext));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("fake.{ext}"));
        fs::write(&path, body).unwrap();
        (path, sha256(body.as_bytes()))
    }

    /// What the elevated shell does, run for real without elevation: an unchanged script runs with its
    /// arguments and language, a changed one is refused.
    #[cfg(unix)]
    #[test]
    fn the_verified_shell_runs_only_the_unchanged_script() {
        let (path, hash) = fake("sh", "echo \"ran $AIRTIGHT_LANG $*\"\n");
        let p = path.to_string_lossy().to_string();
        let run = |hash: &str| {
            let out = if cfg!(target_os = "macos") {
                Command::new("/bin/sh").arg("-c").arg(mac_shell(&p, hash, "zh", &["up".into(), "it's".into()])).output().unwrap()
            } else {
                let (_, argv) = elevated(Os::Linux, &p, hash, "zh", &["up".into(), "it's".into()], "");
                Command::new(&argv[0]).args(&argv[1..]).output().unwrap()
            };
            (out.status.code(), String::from_utf8_lossy(&out.stdout).trim().to_string())
        };
        assert_eq!(run(&hash), (Some(0), "ran zh up it's".to_string()));
        let (code, text) = run(&"0".repeat(64));
        assert_eq!(code, Some(90));
        assert!(text.contains("refusing"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn the_verified_powershell_runs_only_the_unchanged_script() {
        let (path, hash) = fake(
            "ps1",
            "param([string]$A, [string]$B, [string[]]$Config = @(), [switch]$Apply) \
             Write-Host \"ran $env:AIRTIGHT_LANG $A $B [$($Config -join ',')] $([bool]$Apply)\"\r\n",
        );
        let p = path.to_string_lossy().to_string();
        let out = path.with_file_name("out.txt").to_string_lossy().to_string();
        let run = |hash: &str| {
            let _ = fs::remove_file(&out);
            let args = ["Up", "it's", "-Config", "auto", "-Apply"].map(String::from);
            let inner = win_inner(&p, hash, "zh", &args, &out);
            let st = new_command(Os::Windows, &powershell(), &["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encode_ps(&inner)].map(String::from))
                .status().unwrap();
            (st.code(), fs::read_to_string(&out).unwrap_or_default().trim_start_matches('\u{feff}').trim().to_string())
        };
        // -Config and -Apply bind as names, not as values for $B
        assert_eq!(run(&hash), (Some(0), "ran zh Up it's [auto] True".to_string()));
        let (code, text) = run(&"0".repeat(64));
        assert_eq!(code, Some(90));
        assert!(text.contains("refusing"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
