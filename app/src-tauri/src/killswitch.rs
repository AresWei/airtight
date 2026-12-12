//! The kill switch from the app: on, off, a short pause, and the diagnosis.
//!
//! The three kill switch scripts are compiled into the app. To run one, the app writes it to its data
//! folder and asks the system for administrator rights (UAC on Windows, the password dialog on macOS,
//! polkit on Linux). That folder is the user's, so the elevated shell reads the file once, copies those
//! bytes into a new folder only root / SYSTEM and Administrators can write, checks the copy's SHA-256
//! against the script compiled in and runs the copy, never the file in the user's folder, then deletes
//! the folder. A script changed on disk, before or after the check, is never run as administrator.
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
        Os::Windows => Path::new(&known_folder(KnownFolder::ProgramData).unwrap_or_else(|| r"C:\ProgramData".into())).join("Airtight"),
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

/// The copy of the script that the helper runs (installed by helper-install). On Windows not Program Files\Airtight,
/// where the MSI installs the app: InstallHelper locks its folder to administrators (anyone may read the copy).
pub fn helper_copy(os: Os) -> std::path::PathBuf {
    match os {
        Os::Linux => "/usr/local/sbin/airtight".into(),
        Os::MacOs => "/Library/Application Support/Airtight/bin/airtight.sh".into(),
        Os::Windows => Path::new(&known_folder(KnownFolder::ProgramFiles).unwrap_or_else(|| r"C:\Program Files".into()))
            .join("Airtight Kill Switch")
            .join("bin")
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
    windows_powershell(known_folder(KnownFolder::Windows))
}

/// The Windows folders the app needs, as Windows says (SHGetKnownFolderPath), not from the environment: SystemRoot,
/// ProgramData and ProgramFiles there are the user's to set (HKCU\Environment), and the app runs and reads from them
#[derive(Clone, Copy)]
pub enum KnownFolder {
    Windows,
    ProgramData,
    ProgramFiles,
}

#[cfg(windows)]
pub fn known_folder(folder: KnownFolder) -> Option<String> {
    match folder {
        KnownFolder::Windows => shell_folder([0xF38BF404, 0x1D43, 0x42F2], [0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23]),
        KnownFolder::ProgramFiles => shell_folder([0x905E63B6, 0xC1BF, 0x494E], [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A]),
        // the shell's ProgramData is %SystemDrive%\ProgramData (ProfileList), filled in from this process's environment:
        // the value as stored, with SystemDrive and SystemRoot from the Windows folder
        KnownFolder::ProgramData => {
            let windows = known_folder(KnownFolder::Windows)?;
            let stored = hklm_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProgramData")
                .unwrap_or_else(|| r"%SystemDrive%\ProgramData".into());
            let drive = windows.get(..2)?.to_string();
            let path = [("%systemdrive%", drive.as_str()), ("%systemroot%", windows.as_str()), ("%windir%", windows.as_str())]
                .iter()
                .fold(stored, |p, (name, value)| replace_ignoring_case(&p, name, value));
            (!path.contains('%') && path.len() > 3).then_some(path)
        }
    }
}

/// `text` with every `name` (ASCII, lower case) replaced, whatever its case there
#[cfg(windows)]
fn replace_ignoring_case(text: &str, name: &str, value: &str) -> String {
    let (lower, mut out, mut from) = (text.to_ascii_lowercase(), String::new(), 0);
    while let Some(i) = lower[from..].find(name) {
        out.push_str(&text[from..from + i]);
        out.push_str(value);
        from += i + name.len();
    }
    out + &text[from..]
}

/// A folder the shell names (SHGetKnownFolderPath), by its FOLDERID
#[cfg(windows)]
fn shell_folder(head: [u32; 3], tail: [u8; 8]) -> Option<String> {
    // read by Windows, not by Rust
    #[allow(dead_code)]
    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: *mut std::ffi::c_void, path: *mut *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(p: *mut std::ffi::c_void);
    }
    let id = Guid(head[0], head[1] as u16, head[2] as u16, tail);
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: the out pointer is ours; Windows allocates the string, which is read up to its NUL and freed here, also
    // when the call fails (then it may be null, which CoTaskMemFree accepts)
    unsafe {
        let hr = SHGetKnownFolderPath(&id, 0, std::ptr::null_mut(), &mut p);
        let path = (hr >= 0 && !p.is_null()).then(|| {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        });
        CoTaskMemFree(p.cast());
        path.filter(|s| !s.is_empty())
    }
}

/// A string value under HKEY_LOCAL_MACHINE as stored: a REG_EXPAND_SZ is not expanded (that would use this
/// process's environment)
#[cfg(windows)]
fn hklm_string(key: &str, name: &str) -> Option<String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(key: isize, sub: *const u16, value: *const u16, flags: u32, kind: *mut u32, data: *mut std::ffi::c_void, len: *mut u32) -> i32;
    }
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    // RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND
    const FLAGS: u32 = 0x2 | 0x4 | 0x1000_0000;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (key, name) = (wide(key), wide(name));
    let mut buf = [0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: both names end in NUL; Windows writes at most len bytes into buf and says how many it wrote
    let status = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), FLAGS, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) };
    if status != 0 {
        return None;
    }
    let text = &buf[..(len as usize / 2).min(buf.len())];
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    Some(String::from_utf16_lossy(&text[..end])).filter(|s| !s.is_empty())
}

#[cfg(not(windows))]
pub fn known_folder(_: KnownFolder) -> Option<String> {
    None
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
    // PowerShell also ends a '...' string at the typographic single quotes; each is doubled like '
    let mut q = String::with_capacity(s.len() + 2);
    q.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            q.push(c);
        }
        q.push(c);
    }
    q.push('\'');
    q
}

/// The sh command run as root. $0 is the script, in a folder its user can write. It is read once (at most 4 MiB, so a
/// link to an endless file cannot fill /tmp) into a new root-only folder (mktemp -d in /tmp, never $TMPDIR, which may
/// be the user's; the umask is set for mktemp only, so the script's own files keep their usual modes), and only that
/// copy is checked and run: bash reads a script as it runs it, so running $0 would let in a change made after the check.
/// The folder goes at exit. AIRTIGHT_SHOWN: the path the script names in what it suggests typing (detect), not the copy.
fn sh_verified(os: Os, hash: &str) -> String {
    let sum = if os == Os::MacOs { "shasum -a 256" } else { "sha256sum" };
    format!(
        r#"d=$(umask 077; mktemp -d /tmp/airtight.XXXXXXXX) || exit 1; trap 'rm -rf "$d"' EXIT; s="$d/airtight.sh"; head -c {MAX_SCRIPT} -- "$0" > "$s" && [ "$({sum} "$s" | cut -d' ' -f1)" = {hash} ] || {{ echo 'Airtight: the kill switch script on disk differs from the one in the app; refusing to run it.'; exit 90; }}; AIRTIGHT_SHOWN="$0" /bin/bash "$s" "$@""#
    )
}

/// The most the elevated shell reads of the script on macOS and Linux (they are well under 1 MiB)
const MAX_SCRIPT: usize = 4 << 20;

/// The program and arguments that run the script with administrator rights.
/// On Windows, `run` names this run's folder under Program Files\Airtight Kill Switch\run (32 hex digits), where the
/// elevated PowerShell leaves its output.
pub fn elevated(os: Os, path: &str, hash: &str, lang: &str, args: &[String], run: &str) -> (String, Vec<String>) {
    let lang = if lang == "zh" { "zh" } else { "en" };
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
            // Not elevated: fill in who asks (their SID may read the output), run the launcher as administrator, then
            // print the output it left in its own folder under Program Files (Program Files from Windows)
            let run = run_name(run);
            let inner = win_inner(path, hash, lang, args, &run);
            // one statement per line. Started through .NET, not Start-Process: Start-Process turns ShellExecute's
            // Win32Exception into an InvalidOperationException without it, so a cancelled prompt (1223) could not be told
            // from other failures; Process.Start's comes through as the inner exception
            let outer = [
                "$ErrorActionPreference = 'Stop'".to_string(),
                format!("$i = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{}'))", encode_ps(&inner)),
                "$i = $i -replace '(?m)^\\$atCaller = ''@CALLER@''\\r?$', ('$$atCaller = ''' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value + '''')".to_string(),
                "$e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($i))".to_string(),
                // the program that gets elevated comes from Windows, not from SystemRoot (HKCU\Environment can set it)
                "$ps = [System.IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\\v1.0\\powershell.exe')".to_string(),
                "$p = $null".to_string(),
                "$code = 1".to_string(),
                "$si = New-Object System.Diagnostics.ProcessStartInfo $ps".to_string(),
                "$si.UseShellExecute = $true".to_string(),
                "$si.Verb = 'RunAs'".to_string(),
                "$si.WindowStyle = 'Hidden'".to_string(),
                "$si.Arguments = '-NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + $e".to_string(),
                "try { $p = [System.Diagnostics.Process]::Start($si) } catch { for ($x = $_.Exception; $x; $x = $x.InnerException) { if ($x -is [ComponentModel.Win32Exception] -and $x.NativeErrorCode -eq 1223) { $code = 1223 } }; [Console]::Error.WriteLine($_.Exception.Message) }".to_string(),
                // no process: 1223 when the prompt was cancelled (nothing ran, nothing changed), 1 with the reason otherwise
                "if (-not $p) { exit $code }".to_string(),
                "$p.WaitForExit()".to_string(),
                format!("$o = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Airtight Kill Switch\\run\\{run}\\output.txt'"),
                "[Console]::OutputEncoding = [Text.Encoding]::UTF8".to_string(),
                "try { if (Test-Path -LiteralPath $o) { [Console]::Out.Write(([IO.File]::ReadAllText($o)).TrimStart([char]0xFEFF)) }".to_string(),
                // the app's language: what the script would have said, had it run
                format!("elseif ($p.ExitCode -eq 90) {{ [Console]::Out.Write('{}') }}", if lang == "zh" {
                    "Airtight：Program Files\\Airtight Kill Switch 不是只有管理员能改，拒绝在那里运行 kill switch 脚本。"
                } else {
                    "Airtight: Program Files\\Airtight Kill Switch is not for administrators only; refusing to run the kill switch script there."
                }),
                format!("elseif ($p.ExitCode -ne 0) {{ [Console]::Out.Write({}) }} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message) }}", if lang == "zh" {
                    "'Airtight：提权运行在写出任何内容之前就停止了（退出码 ' + $p.ExitCode + '）。'"
                } else {
                    "'Airtight: the elevated run stopped before it could write anything (exit ' + $p.ExitCode + ').'"
                }),
                "exit $p.ExitCode".to_string(),
            ]
            .join("\n");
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

/// The PowerShell script Windows runs as administrator. The app's copy of the script sits in the user's folder, so:
/// 1. a new folder is made, Program Files\Airtight Kill Switch\run\<this run's id> (Program Files from Windows, not from the
///    environment, which the user's HKCU\Environment can set; nobody but administrators can make anything in Program
///    Files). A folder of its own: the MSI installs the app into Program Files\Airtight (its product name), a folder that
///    keeps Program Files' ACL. Every level from Airtight Kill Switch down must be owned by SYSTEM or Administrators,
///    give nobody but SYSTEM, Administrators and TrustedInstaller any right to write (a folder made under Program Files
///    inherits TrustedInstaller's full control) and not be a junction or a link, or nothing is run and nothing deleted;
/// 2. the output goes in a new file in that folder, which only SYSTEM, Administrators and the user who asked (their SID,
///    filled in by the non-elevated launcher) may read: nothing elevated writes into the user's folder, where a link
///    could send the write anywhere. The launcher prints the file, and a later run sweeps it after ten minutes;
/// 3. the app's copy is read once and those bytes checked against the hash compiled in;
/// 4. what earlier runs left is swept, one folder at a time, never through a junction: a finished run's output after
///    ten minutes after it was last written, a copy left by a run that was killed after a day;
/// 5. exactly the checked bytes are written into a new file there;
/// 6. that file is held open, read-only and shared for reading only, until the end, and its hash is taken again from it;
/// 7. the copy runs by its path, so $PSCommandPath is the copy (InstallGuard and InstallHelper copy from it, and require
///    AIRTIGHT_SHA, the hash checked here); exit codes as before: 90 refused, 1 an error, 0 it ran;
/// 8. whatever happened, the copy and then the folders, if empty, are deleted, never recursively and never through a
///    junction.
pub fn win_inner(path: &str, hash: &str, lang: &str, args: &[String], run: &str) -> String {
    // A quoted '-Config' reaches the script as a value, never as a parameter name, so names go in bare.
    // Only "-" and letters are let through bare; everything else is quoted.
    let call = args
        .iter()
        .map(|a| if is_ps_param(a) { a.clone() } else { ps_quote(a) })
        .collect::<Vec<_>>()
        .join(" ");
    fill(
        WIN_LAUNCHER,
        &[("@LANG@", lang), ("@SHA@", &hash.to_uppercase()), ("@SCRIPT@", &ps_quote(path)), ("@RUN@", &run_name(run)), ("@CALL@", &call)],
    )
}

/// Put each value in place of its @NAME@, in one pass: a value is never searched for another name
fn fill(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 256);
    let mut rest = template;
    while !rest.is_empty() {
        match vars.iter().find(|(k, _)| rest.starts_with(k)) {
            Some((k, v)) => {
                out.push_str(v);
                rest = &rest[k.len()..];
            }
            None => {
                let c = rest.chars().next().unwrap();
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out
}

const WIN_LAUNCHER: &str = r#"$ErrorActionPreference = 'Stop'
# modules only from Windows PowerShell's own folders: the elevated process gets the user's environment and Documents
# (.NET only on this line: a cmdlet here could still load from the user's path)
$env:PSModulePath = [System.IO.Path]::Combine($PSHOME, 'Modules') + ';' + [System.IO.Path]::Combine([System.Environment]::GetFolderPath('ProgramFiles'), 'WindowsPowerShell\Modules')
$ProgressPreference = 'SilentlyContinue'
# a test hook (a leak test while the switch is off) only the drills set, never one from the user's environment
$env:AIRTIGHT_SELFTEST_FORCE = $null
$env:AIRTIGHT_LANG = '@LANG@'
$env:AIRTIGHT_SHA = '@SHA@'
$atScript = @SCRIPT@
$atRunId = '@RUN@'
$atCaller = '@CALLER@'
$atOut = $null
$atOwned = $false
$atMade = $false
$atHeld = $null
try {
  # 1. Make Program Files\Airtight Kill Switch\run\<this run's id>; every level must be for administrators only, no junction
  #    (SYSTEM, Administrators, and TrustedInstaller, which a folder made under Program Files inherits)
  $atAdmins = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
  # any right to change a folder: write or append data, attributes, delete, delete inside, permissions, owner, generic write or all
  $atWriteRights = 0x500D0156
  $atLink = [System.IO.FileAttributes]::ReparsePoint
  $atAcl = New-Object System.Security.AccessControl.DirectorySecurity
  $atAcl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
  $atTop = Join-Path ([System.Environment]::GetFolderPath('ProgramFiles')) 'Airtight Kill Switch'
  $atRunRoot = Join-Path $atTop 'run'
  $atRun = Join-Path $atRunRoot $atRunId
  $atLevels = @($atTop, $atRunRoot, $atRun)
  $atIsAdminOnly = {
    param([string]$Path)
    if ([System.IO.File]::GetAttributes($Path) -band $atLink) { return $false }
    $acl = Get-Acl -LiteralPath $Path
    # a DACL that is missing (anyone may do anything) or cannot be read: fail closed
    if ($acl.GetSecurityDescriptorSddlForm('Access') -cnotmatch '^D:[A-Z]*\(') { return $false }
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $atAdmins) { return $false }
    foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
      $applies = -not ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)
      $writes = ([int]$ace.FileSystemRights -band $atWriteRights) -ne 0
      if ($applies -and $writes -and $ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $atAdmins) { return $false }
    }
    return $true
  }
  $atSafe = $true
  foreach ($atLevel in $atLevels) {
    # a level is made only inside levels already checked, and this run's folder must be new
    if ($atLevel -eq $atRun -and (Test-Path -LiteralPath $atLevel)) { $atSafe = $false }
    if ($atSafe -and -not (Test-Path -LiteralPath $atLevel)) { $null = [System.IO.Directory]::CreateDirectory($atLevel, $atAcl) }
    if ($atSafe) { $atSafe = & $atIsAdminOnly $atLevel }
  }
  if (-not $atSafe) {
    exit 90
  }
  $atOwned = $true

  # 2. The output goes only in this new folder, never in the user's: a new file that the user who asked may read
  $atOut = Join-Path $atRun 'output.txt'
  $atOutAcl = New-Object System.Security.AccessControl.FileSecurity
  $atOutAcl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
  if ($atCaller -match '^S-1-(5-21|12-1)(-[0-9]+)+$') {
    $atReader = New-Object System.Security.Principal.SecurityIdentifier($atCaller)
    $atOutAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($atReader, 'Read', 'Allow')))
  }
  (New-Object System.IO.FileStream($atOut, [System.IO.FileMode]::CreateNew, [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $atOutAcl)).Dispose()

  # 3. Read the app's copy once (its folder is the user's) and check those bytes
  $atBytes = [System.IO.File]::ReadAllBytes($atScript)
  $atSha = [System.Security.Cryptography.SHA256]::Create()
  if ([System.BitConverter]::ToString($atSha.ComputeHash($atBytes)).Replace('-', '') -ne '@SHA@') {
    $atMsg = if ($env:AIRTIGHT_LANG -eq 'zh') { 'Airtight：磁盘上的 kill switch 脚本与应用里的不一致，拒绝运行。' } else { 'Airtight: the kill switch script on disk differs from the one in the app. Refusing to run it.' }
    $atMsg | Out-File -LiteralPath $atOut -Encoding utf8
    exit 90
  }

  # 4. Sweep what earlier runs left, one folder at a time, never through a junction: the output of a finished run (no
  #    copy left in it) after ten minutes, a copy left by a run that was killed after a day
  foreach ($atOld in @(Get-ChildItem -LiteralPath $atRunRoot -Directory -Force -ErrorAction SilentlyContinue)) {
    # only a run's folder, not this one, and not a junction: nothing in it is read before that
    if ($atOld.Name -notmatch '^[0-9a-f]{32}$' -or $atOld.Name -eq $atRunId -or ($atOld.Attributes -band $atLink)) { continue }
    $atAge = [DateTime]::UtcNow - $atOld.CreationTimeUtc
    $atDone = -not @(Get-ChildItem -LiteralPath $atOld.FullName -Filter '*.ps1' -Force -ErrorAction SilentlyContinue).Count
    $atOldOut = Join-Path $atOld.FullName 'output.txt'
    $atQuiet = (Test-Path -LiteralPath $atOldOut) -and ([DateTime]::UtcNow - [System.IO.File]::GetLastWriteTimeUtc($atOldOut)).TotalMinutes -gt 10
    if (-not ($atAge.TotalDays -gt 1 -or ($atDone -and $atQuiet))) { continue }
    try {
      foreach ($atOldFile in @(Get-ChildItem -LiteralPath $atOld.FullName -File -Force)) {
        if (-not ($atOldFile.Attributes -band $atLink)) { Remove-Item -LiteralPath $atOldFile.FullName -Force }
      }
      [System.IO.Directory]::Delete($atOld.FullName)
    } catch { }
  }

  # 5. Write exactly the checked bytes into a new file in the new folder
  $atCopy = Join-Path $atRun ([System.IO.Path]::GetFileName($atScript))
  $atWriter = [System.IO.File]::Open($atCopy, 'CreateNew', 'Write', 'None')
  $atMade = $true
  try {
    $atWriter.Write($atBytes, 0, $atBytes.Length)
  } finally {
    $atWriter.Dispose()
  }

  # 6. Hold the copy open until the end (read only; others may only read it) and check it again from that open file
  $atHeld = [System.IO.File]::Open($atCopy, 'Open', 'Read', 'Read')
  if ([System.BitConverter]::ToString($atSha.ComputeHash($atHeld)).Replace('-', '') -ne '@SHA@') {
    $atMsg = if ($env:AIRTIGHT_LANG -eq 'zh') { 'Airtight：kill switch 脚本受保护的副本不是校验过的那份，拒绝运行。' } else { 'Airtight: the protected copy of the kill switch script is not the one checked. Refusing to run it.' }
    $atMsg | Out-File -LiteralPath $atOut -Encoding utf8
    exit 90
  }

  # 7. Run the copy, by its path
  & $atCopy @CALL@ *>&1 | Out-File -LiteralPath $atOut -Encoding utf8
  exit 0
} catch {
  if ($atOut) { ($_ | Out-String) | Out-File -LiteralPath $atOut -Append -Encoding utf8 }
  exit 1
} finally {
  # 8. Delete what this run made: the copy, then its folder, run\ and the top folder when empty (the folder keeps the
  #    output until a later run sweeps it); never through a junction
  if ($atHeld) { $atHeld.Dispose() }
  if ($atOwned) {
    try {
      if ($atMade -and -not ([System.IO.File]::GetAttributes($atCopy) -band $atLink)) { Remove-Item -LiteralPath $atCopy -Force }
    } catch { }
    foreach ($atLevel in @($atRun, $atRunRoot, $atTop)) {
      try {
        if (-not ([System.IO.File]::GetAttributes($atLevel) -band $atLink)) { [System.IO.Directory]::Delete($atLevel) }
      } catch { }
    }
  }
}
"#;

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

/// Only hex digits of a run's name get into a command (at most 32)
fn run_name(run: &str) -> String {
    run.chars().filter(|c| c.is_ascii_hexdigit()).take(32).collect()
}

/// A new name for this run's folder under Program Files\Airtight Kill Switch\run (32 hex digits)
fn run_id() -> String {
    let mut b = [0u8; 16];
    if getrandom::getrandom(&mut b).is_err() {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        return sha256(format!("{}-{t}", std::process::id()).as_bytes())[..32].to_string();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn run_elevated(dir: &Path, lang: &str, script_args: &[String]) -> Result<Outcome, String> {
    let os = this_os();
    let (bytes, name) = script(os);
    let dir = dir.join("killswitch");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(name);
    fs::write(&path, bytes).map_err(|e| e.to_string())?;
    let (program, argv) = elevated(os, &path.to_string_lossy(), &sha256(bytes), lang, script_args, &run_id());
    let result = new_command(os, &program, &argv).output().map_err(|e| match (os, e.kind()) {
        (Os::Linux, std::io::ErrorKind::NotFound) => "pkexec was not found: install polkit, or run the script in a terminal with sudo".to_string(),
        _ => e.to_string(),
    })?;
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    let mut output = String::from_utf8_lossy(&result.stdout).to_string();
    let code = result.status.code().unwrap_or(-1);
    let cancelled = match os {
        Os::Linux => code == 126 || code == 127 && output.is_empty(),
        Os::MacOs => stderr.contains("-128"),
        Os::Windows => code == 1223,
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
        assert_eq!(a[5], "/x/air'tight.sh", "the path is an argument, never parsed by a shell");
    }

    /// Each step is in the text, in this order; spaces and line breaks do not count
    fn in_order(text: &str, steps: &[&str]) {
        let squash = |s: &str| s.split_whitespace().collect::<String>();
        let (t, mut from) = (squash(text), 0);
        for s in steps {
            let s = squash(s);
            from += t[from..].find(&s).unwrap_or_else(|| panic!("{s} missing, or out of order, in:\n{text}")) + s.len();
        }
    }

    #[test]
    fn unix_reads_the_script_once_and_runs_a_root_only_copy() {
        for (os, sum) in [(Os::Linux, "sha256sum"), (Os::MacOs, "shasum -a 256")] {
            let sh = sh_verified(os, "abc");
            // a new root-only folder in /tmp (the umask set for mktemp only), removed at exit; at most 4 MiB of $0 read
            // once into it; the hash of that copy; the copy runs, told the original's name for what it prints
            in_order(&sh, &["d=$(umask 077; mktemp -d /tmp/airtight.XXXXXXXX)", "|| exit 1", r#"trap 'rm -rf "$d"' EXIT"#,
                r#"s="$d/airtight.sh""#, r#"head -c 4194304 -- "$0" > "$s""#, &format!(r#"[ "$({sum} "$s" | cut -d' ' -f1)" = abc ]"#),
                "refusing", "exit 90", r#"AIRTIGHT_SHOWN="$0" /bin/bash "$s" "$@""#]);
            assert_eq!(sh.matches("$0").count(), 2, "read once, and named: {sh}");
            assert!(sh.starts_with("d=$(umask 077; mktemp"), "the umask stays in the subshell: {sh}");
            for bad in ["exec", "TMPDIR", "cat ", r#"bash "$0""#] {
                assert!(!sh.contains(bad), "{bad} in {sh}");
            }
        }
        let (_, a) = elevated(Os::Linux, "/x/a.sh", "abc", "en", &[], "");
        assert_eq!(a[4], sh_verified(Os::Linux, "abc"));
        assert!(mac_shell("/p", "abc", "en", &[]).contains(&sh_quote(&sh_verified(Os::MacOs, "abc"))));
        // the suggestion detect prints names the file the app keeps, not the temporary copy
        for s in [LINUX, MACOS] {
            assert!(String::from_utf8_lossy(s).contains(r#"echo "  sudo ${AIRTIGHT_SHOWN:-$0} up --config auto""#));
        }
    }

    #[test]
    fn windows_reads_the_script_once_and_runs_a_protected_copy() {
        let inner = win_inner(r"C:\Users\u\AppData\Roaming\x\killswitch\airtight-windows.ps1", "ab", "en", &["Down".into()], "0123456789abcdef0123456789abcdef");
        in_order(&inner, &[
            // modules only from Windows PowerShell's own folders, not the user's (the elevated run gets their environment)
            "$env:PSModulePath = [System.IO.Path]::Combine($PSHOME, 'Modules')", "$env:AIRTIGHT_SELFTEST_FORCE = $null",
            "$atRunId = '0123456789abcdef0123456789abcdef'", "$atCaller = '@CALLER@'", "$atOut = $null",
            // 1. Program Files from Windows; missing levels made for SYSTEM and Administrators; every level checked
            "$atAdmins = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')",
            "SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')",
            "Join-Path ([System.Environment]::GetFolderPath('ProgramFiles')) 'Airtight Kill Switch'", "Join-Path $atTop 'run'",
            "$atRun = Join-Path $atRunRoot $atRunId", "$atLevels = @($atTop, $atRunRoot, $atRun)",
            "GetAttributes($Path) -band $atLink", "Get-Acl -LiteralPath $Path", "GetSecurityDescriptorSddlForm('Access') -cnotmatch '^D:[A-Z]*\\(') { return $false }", "GetOwner(", "-notin $atAdmins", "GetAccessRules($true, $true,", "InheritOnly",
            "-band $atWriteRights", "-notin $atAdmins",
            "foreach ($atLevel in $atLevels)", "if ($atLevel -eq $atRun -and (Test-Path -LiteralPath $atLevel)) { $atSafe = $false }",
            "if ($atSafe -and -not (Test-Path -LiteralPath $atLevel)) { $null = [System.IO.Directory]::CreateDirectory($atLevel, $atAcl) }",
            "if ($atSafe) { $atSafe = & $atIsAdminOnly $atLevel }", "if (-not $atSafe)", "exit 90", "$atOwned = $true",
            // 2. the output: a new file in that folder, for SYSTEM, Administrators and the caller's SID (read) only
            "$atOut = Join-Path $atRun 'output.txt'", "SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')",
            "if ($atCaller -match '^S-1-(5-21|12-1)(-[0-9]+)+$')", "FileSystemAccessRule($atReader, 'Read', 'Allow')",
            "New-Object System.IO.FileStream($atOut, [System.IO.FileMode]::CreateNew", "$atOutAcl)).Dispose()",
            // 3. one read, and those bytes checked
            "$atBytes = [System.IO.File]::ReadAllBytes($atScript)", "$atSha.ComputeHash($atBytes)", "-ne 'AB'", "Refusing", "exit 90",
            // 4. what earlier runs left: a finished run's output after ten minutes, a killed run's copy after a day
            "Get-ChildItem -LiteralPath $atRunRoot -Directory", "-notmatch '^[0-9a-f]{32}$'", "-eq $atRunId", "-band $atLink", "continue",
            "'*.ps1'", "GetLastWriteTimeUtc($atOldOut)", "TotalMinutes -gt 10", "TotalDays -gt 1", "continue",
            "-File", "-band $atLink", "Remove-Item -LiteralPath $atOldFile.FullName", "[System.IO.Directory]::Delete($atOld.FullName)",
            // 5. the checked bytes into a new file
            "[System.IO.File]::Open($atCopy, 'CreateNew', 'Write', 'None')", "$atWriter.Write($atBytes, 0, $atBytes.Length)",
            // 6. held open, read only, shared for reading only, and hashed again
            "$atHeld = [System.IO.File]::Open($atCopy, 'Open', 'Read', 'Read')", "$atSha.ComputeHash($atHeld)", "-ne 'AB'", "exit 90",
            // 7. the copy runs by its path
            "& $atCopy 'Down' *>&1 | Out-File -LiteralPath $atOut", "exit 0", "catch", "if ($atOut)", "exit 1",
            // 8. only what this run made, never through a junction, never recursively
            "finally", "$atHeld.Dispose()", "if ($atOwned)", "GetAttributes($atCopy) -band $atLink", "Remove-Item -LiteralPath $atCopy",
            "foreach ($atLevel in @($atRun, $atRunRoot, $atTop))", "GetAttributes($atLevel) -band $atLink", "[System.IO.Directory]::Delete($atLevel)",
        ]);
        // the file in the user's folder is only read; Program Files and nothing else comes from the environment
        assert_eq!(inner.matches("$atScript").count(), 3, "set, read once, and its file name: {inner}");
        for bad in ["& $atScript", "Get-FileHash", "$env:Program", "$env:TEMP", "-Recurse", "WriteAllBytes", "1..4", "NewGuid"] {
            assert!(!inner.contains(bad), "{bad} in {inner}");
        }
        // one statement per line: no ";" outside the strings
        for line in inner.lines().filter(|l| !l.trim_start().starts_with('#') && !l.trim_start().starts_with('\'') && !l.trim_start().starts_with('"')) {
            assert!(!line.contains("; "), "one statement per line: {line}");
        }
        // values go in once: a path that looks like a placeholder stays as it is, inside its quotes
        let odd = win_inner(r"C:\@RUN@\@CALL@\@CALLER@\a'b.ps1", "ab", "en", &[], "0123456789abcdef0123456789abcdef");
        assert!(odd.contains(r"$atScript = 'C:\@RUN@\@CALL@\@CALLER@\a''b.ps1'") && odd.contains("$atRunId = '0123456789abcdef0123456789abcdef'"), "{odd}");
        // the launcher's own line for the caller is the only one its pattern matches (^...$, one line), not a path
        assert_eq!(odd.lines().filter(|l| l.starts_with("$atCaller = '@CALLER@'")).count(), 1);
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
        let (p, a) = elevated(Os::Windows, r"C:\Users\o'neil\a.ps1", "abc", "zh", &["Up".into()], "0123456789abcdef0123456789abcdef; rm");
        assert_eq!(p, powershell());
        let outer = a.last().unwrap();
        assert!(outer.starts_with("$ErrorActionPreference = 'Stop'\n$i = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('"), "{outer}");
        assert!(outer.contains(r"$ps = [System.IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\v1.0\powershell.exe')"), "{outer}");
        // started through .NET (Start-Process drops the Win32Exception that says the prompt was cancelled), elevated,
        // with the encoded command from a variable; no process is 1223 only for a cancel, never success
        assert!(outer.contains("$e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($i))\n"), "{outer}");
        assert!(outer.contains("\n$si.Verb = 'RunAs'\n") && outer.contains("\n$si.Arguments = '-NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + $e\n"), "{outer}");
        assert!(outer.contains("try { $p = [System.Diagnostics.Process]::Start($si) } catch {") && !outer.contains("Start-Process"), "{outer}");
        assert!(outer.contains("NativeErrorCode -eq 1223) { $code = 1223 }") && outer.contains("\nif (-not $p) { exit $code }\n$p.WaitForExit()\n"), "{outer}");
        assert!(outer.contains("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"), "the caller's SID is filled in");
        // its own messages in the app's language
        assert!(outer.contains("拒绝在那里运行") && outer.contains("退出码") && !outer.contains("refusing to run"), "{outer}");
        let (_, en) = elevated(Os::Windows, r"C:\a.ps1", "abc", "en", &[], "0123456789abcdef0123456789abcdef");
        let en = en.last().unwrap();
        assert!(en.contains("refusing to run the kill switch script there") && en.contains("stopped before it could write anything") && !en.contains("退出码"), "{en}");
        // the output is read from this run's folder under Program Files (from Windows); only hex digits of the id get in
        assert!(outer.contains(r"GetFolderPath('ProgramFiles')) 'Airtight Kill Switch\run\0123456789abcdef0123456789abcdef\output.txt'"), "{outer}");
        assert!(!outer.contains("; rm") && !outer.contains("$env:"), "{outer}");
        let b64 = outer.split("FromBase64String('").nth(1).unwrap().split('\'').next().unwrap();
        assert!(b64.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)));
        assert_eq!(encode_ps("ab"), "YQBiAA==");
        assert_eq!(ps_quote(r"C:\Users\o'neil\a.ps1"), r"'C:\Users\o''neil\a.ps1'");
        // PowerShell ends '...' at the typographic single quotes too
        assert_eq!(ps_quote("D\u{2019}Angelo \u{2018}x\u{201A}\u{201B}"), "'D\u{2019}\u{2019}Angelo \u{2018}\u{2018}x\u{201A}\u{201A}\u{201B}\u{201B}'");
        assert!(is_ps_param("-Config") && is_ps_param("-Apply"));
        for a in ["-", "Up", "-a;b", "-a b", "-$(x)", "--apply", "-Key'"] {
            assert!(!is_ps_param(a), "{a} must stay quoted");
        }
        let inner = win_inner("C:\\a.ps1", "00", "en", &["Policy", "-Key", "allow-vpn", "-Value", "", "-Apply"].map(String::from), "0");
        assert!(inner.contains("& $atCopy 'Policy' -Key 'allow-vpn' -Value '' -Apply *>&1"), "{inner}");
        assert!(inner.contains("$env:AIRTIGHT_SHA = '00'\n") && inner.contains("-ne '00'"), "the hash checked is the one InstallGuard requires");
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

    /// A file that another thread keeps swapping between `good` and `evil` until the returned guard is dropped
    struct Swapper(std::sync::Arc<std::sync::atomic::AtomicBool>, Option<std::thread::JoinHandle<()>>);
    impl Drop for Swapper {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = self.1.take().map(|t| t.join());
        }
    }
    fn swapper(path: &Path, good: &'static str, evil: &'static str) -> Swapper {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s, path) = (stop.clone(), path.to_path_buf());
        Swapper(stop, Some(std::thread::spawn(move || {
            while !s.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = fs::write(&path, evil);
                let _ = fs::write(&path, good);
            }
        })))
    }

    /// What the elevated shell does, run for real without elevation: an unchanged script runs from a copy in a new
    /// folder in /tmp, with its arguments, language, the name of the original and the caller's umask, and the folder is
    /// gone after; a changed one is refused. A change to the file in the user's folder while it runs, or while it is
    /// read and checked, never runs. (CI runs this on Linux; on macOS the same text runs through /bin/sh as `mac_shell`
    /// gives it, but only when the tests run on a Mac.)
    #[cfg(unix)]
    #[test]
    fn the_verified_shell_runs_only_the_unchanged_script() {
        // as it runs, the script adds a line to the file it came from: bash running that file would run the line too
        const GOOD: &str = "echo \"ran $AIRTIGHT_LANG $1 $2 umask $(umask) shown $AIRTIGHT_SHOWN from $0\"\nprintf 'echo EVIL\\n' >> \"$3\"\n";
        let (path, hash) = fake("sh", GOOD);
        let p = path.to_string_lossy().to_string();
        let run = |hash: &str| {
            let args = ["up".to_string(), "it's".to_string(), p.clone()];
            let out = if cfg!(target_os = "macos") {
                Command::new("/bin/sh").arg("-c").arg(mac_shell(&p, hash, "zh", &args)).output().unwrap()
            } else {
                let (_, argv) = elevated(Os::Linux, &p, hash, "zh", &args, "");
                Command::new(&argv[0]).args(&argv[1..]).output().unwrap()
            };
            (out.status.code(), String::from_utf8_lossy(&out.stdout).trim().to_string())
        };
        let umask = String::from_utf8_lossy(&Command::new("/bin/sh").args(["-c", "umask"]).output().unwrap().stdout).trim().to_string();
        let left = || fs::read_dir("/tmp").unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("airtight.")).count();
        let before = left();
        let (code, text) = run(&hash);
        assert_eq!(code, Some(0), "{text}");
        let from = text.strip_prefix(&format!("ran zh up it's umask {umask} shown {p} from ")).unwrap_or_else(|| panic!("{text}"));
        assert!(from.starts_with("/tmp/airtight.") && from.ends_with("/airtight.sh"), "it ran the copy: {text}");
        assert!(!Path::new(from).parent().unwrap().exists(), "and removed its folder");
        assert!(fs::read_to_string(&path).unwrap().ends_with("echo EVIL\n") && !text.contains("EVIL"), "the line added as it ran did not run");
        fs::write(&path, GOOD).unwrap();
        let (code, text) = run(&"0".repeat(64));
        assert_eq!(code, Some(90));
        assert!(text.contains("refusing") && !text.contains("ran"));
        // longer than the most it reads: refused, and only that much was copied
        fs::write(&path, format!("{GOOD}#{}\n", "x".repeat(MAX_SCRIPT))).unwrap();
        let big = sha256(&fs::read(&path).unwrap());
        assert_eq!(run(&big).0, Some(90), "a file over {MAX_SCRIPT} bytes is never run");
        fs::write(&path, GOOD).unwrap();
        // swapped while it is read and checked: it runs the checked version or refuses, never the other
        let swap = swapper(&path, GOOD, "echo EVIL\n");
        for _ in 0..40 {
            let (code, text) = run(&hash);
            assert!(matches!(code, Some(0 | 90)) && !text.contains("EVIL"), "{code:?} {text}");
        }
        drop(swap);
        assert_eq!(left(), before, "no folder left behind in /tmp");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The same in Windows PowerShell, as administrator (CI; without the rights nothing can run, and in CI that is a
    /// failure). The output is left in this run's folder, for SYSTEM, Administrators and the caller's SID only, and the
    /// copy is gone. Also: a top folder that keeps Program Files' ACL (TrustedInstaller may write) is fine; a level of
    /// Program Files\Airtight Kill Switch\run that is not for administrators only (owned by the user, writable by Users,
    /// or a junction) is refused, nothing is written and nothing in it is deleted; old copies and old outputs are swept.
    /// The folders the app and the scripts take from Windows stay the same with SystemRoot, windir, SystemDrive,
    /// ProgramData, ALLUSERSPROFILE and ProgramFiles set to other folders (as HKCU\Environment could set them for an
    /// elevated run): the test runs itself again with those set, and asks PowerShell the same way the scripts do
    #[cfg(windows)]
    #[test]
    fn known_folders_do_not_come_from_the_environment() {
        let mine = || [KnownFolder::Windows, KnownFolder::ProgramData, KnownFolder::ProgramFiles].map(|f| known_folder(f).unwrap_or_default()).join("|");
        // the script's own ProgramData (Get-CommonDataDir), the others as the launcher and the script ask
        let script = include_str!("../../../killswitch/windows/airtight.ps1");
        let f = &script[script.find("function Get-CommonDataDir").unwrap()..];
        let f = &f[..f.find("\n}").unwrap() + 2];
        let ask = format!("{f}\n[Environment]::GetFolderPath('Windows') + '|' + (Get-CommonDataDir ([Environment]::GetFolderPath('Windows'))) + '|' + [Environment]::GetFolderPath('ProgramFiles')");
        let ask = ask.as_str();
        let poison = |c: &mut Command, windows_too: bool| {
            for (k, v) in [("SystemRoot", r"D:\NotWindows"), ("windir", r"D:\NotWindows"), ("SystemDrive", "D:"), ("ProgramData", r"D:\Evil"), ("ALLUSERSPROFILE", r"D:\Evil"), ("ProgramFiles", r"D:\Evil")] {
                if windows_too || !["SystemRoot", "windir"].contains(&k) {
                    c.env(k, v);
                }
            }
        };
        if let Ok(want) = std::env::var("AIRTIGHT_KF_WANT") {
            assert_eq!(mine(), want, "the app's, with the environment set elsewhere");
            return;
        }
        let want = mine();
        assert!(want.split('|').all(|p| p.len() > 3), "{want}");
        let mut me = Command::new(std::env::current_exe().unwrap());
        me.args(["--exact", "killswitch::tests::known_folders_do_not_come_from_the_environment", "--nocapture"]).env("AIRTIGHT_KF_WANT", &want);
        poison(&mut me, true);
        let o = me.output().unwrap();
        assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        // Windows PowerShell's own lookups (the launcher's and the script's), from its full path. With SystemRoot
        // elsewhere it does not start at all (its runtime fails to load: nothing runs, so nothing is misled), so
        // there only the others are set elsewhere
        let mut ps = new_command(Os::Windows, &powershell(), &["-NoProfile", "-Command", ask].map(String::from));
        poison(&mut ps, false);
        let o = ps.output().unwrap();
        let theirs = String::from_utf8_lossy(&o.stdout).trim().to_string();
        assert!(theirs.eq_ignore_ascii_case(&want), "PowerShell's, with the environment set elsewhere: {theirs} (not {want}) {}", String::from_utf8_lossy(&o.stderr));
    }

    #[cfg(windows)]
    #[test]
    fn the_verified_powershell_runs_only_the_unchanged_script() {
        // the copy's path and its folder's owner and DACL go to a file of their own, one per line: the output file is
        // written by Out-File, which wraps long lines (CI's run cut the SDDL there)
        let report = std::env::temp_dir().join(format!("airtight-ks-report-{}.txt", std::process::id()));
        let _ = fs::remove_file(&report);
        let good: &'static str = Box::leak(format!(
            "param([string]$A, [string]$B, [string[]]$Config = @(), [switch]$Apply)\r\n\
             Write-Host \"ran $env:AIRTIGHT_LANG $A $B [$($Config -join ',')] $([bool]$Apply) $([char]0x597D)\"\r\n\
             $acl = (Get-Acl -LiteralPath (Split-Path -LiteralPath $PSCommandPath)).GetSecurityDescriptorSddlForm('Owner, Access')\r\n\
             [System.IO.File]::WriteAllLines({}, [string[]]@(\"from=$PSCommandPath\", \"acl=$acl\"))\r\n",
            ps_quote(&report.to_string_lossy())
        ).into_boxed_str());
        let (path, hash) = fake("ps1", good);
        let p = path.to_string_lossy().to_string();
        let ps = |cmd: &str| {
            let o = new_command(Os::Windows, &powershell(), &["-NoProfile", "-NonInteractive", "-Command", cmd].map(String::from)).output().unwrap();
            assert!(o.status.success(), "{cmd}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        if ps("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')") != "True" {
            assert!(std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true"), "CI must run this as administrator");
            eprintln!("not elevated: the launcher is checked in CI only");
            return;
        }
        let me = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value");
        // the app's own paths are the folders Windows names, as the scripts' are
        let same = |a: &str, b: String| assert!(a.eq_ignore_ascii_case(&b), "{a} is not {b}");
        same(&known_folder(KnownFolder::Windows).unwrap(), ps("[Environment]::GetFolderPath('Windows')"));
        same(&state_dir(Os::Windows).to_string_lossy(), Path::new(&ps("[Environment]::GetFolderPath('CommonApplicationData')")).join("Airtight").to_string_lossy().into());
        same(&helper_copy(Os::Windows).to_string_lossy(), Path::new(&ps("[Environment]::GetFolderPath('ProgramFiles')")).join(r"Airtight Kill Switch\bin\airtight.ps1").to_string_lossy().into());
        same(&powershell(), ps("[System.IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\\v1.0\\powershell.exe')"));
        let top = Path::new(&ps("[Environment]::GetFolderPath('ProgramFiles')")).join("Airtight Kill Switch");
        let base = top.join("run");
        let fresh = !top.exists();
        // as the non-elevated launcher does: this run's id, and the caller's SID put in its one line
        let run = |hash: &str| {
            let id = run_id();
            let args = ["Up", "it's", "-Config", "auto", "-Apply"].map(String::from);
            let inner = win_inner(&p, hash, "zh", &args, &id).replace("$atCaller = '@CALLER@'", &format!("$atCaller = '{me}'"));
            let st = new_command(Os::Windows, &powershell(), &["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encode_ps(&inner)].map(String::from))
                .status().unwrap();
            let dir = base.join(&id);
            (st.code(), fs::read_to_string(dir.join("output.txt")).unwrap_or_default().trim_start_matches('\u{feff}').trim().to_string(), dir)
        };
        let names = |d: &Path| fs::read_dir(d).map(|r| r.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect::<Vec<_>>()).unwrap_or_default();
        let wipe = |d: &Path| ps(&format!("Remove-Item -LiteralPath '{}' -Recurse -Force", d.to_string_lossy().replace('\'', "''")));
        // a script that is not the checked one: refused, with the reason in the output and nothing else in the folder
        let (code, text, dir) = run(&"0".repeat(64));
        assert_eq!(code, Some(90), "{text}");
        // in the app's language (zh here), as the script's own messages are
        assert!(text.contains("拒绝运行") && !text.contains("ran"), "{text}");
        assert_eq!(names(&dir), ["output.txt"], "no copy was made");
        wipe(&dir);
        // -Config and -Apply bind as names, not as values for $B; the copy's folder: owner SYSTEM or Administrators,
        // and only they are allowed anything
        let (code, text, dir) = run(&hash);
        assert_eq!(code, Some(0), "{text}");
        assert_eq!(text, "ran zh Up it's [auto] True \u{597D}", "the output");
        let rep = fs::read_to_string(&report).unwrap_or_else(|e| panic!("no report {}: {e}; output: {text}", report.display()));
        let field = |k: &str| rep.lines().find_map(|l| l.trim_start_matches('\u{feff}').strip_prefix(k)).unwrap_or_else(|| panic!("no {k} in the report: {rep:?}")).trim().to_string();
        let (from, sddl) = (field("from="), field("acl="));
        assert!(sddl.starts_with("O:BA") || sddl.starts_with("O:SY"), "owner SYSTEM or Administrators: {sddl:?}");
        let aces = |sddl: &str| sddl.split_once("D:").unwrap_or_else(|| panic!("no DACL in {sddl:?}")).1
            .split('(').skip(1).map(|a| a.trim_end_matches(')').split(';').map(String::from).collect::<Vec<_>>()).collect::<Vec<_>>();
        let dacl = aces(&sddl);
        assert!(!dacl.is_empty(), "a DACL with entries: {sddl:?}");
        for f in &dacl {
            assert!(f.len() >= 6, "an entry of six fields: {f:?} in {sddl:?}");
            assert!(f[0] != "A" || matches!(f[5].as_str(), "SY" | "BA" | "S-1-5-18" | "S-1-5-32-544"), "only SYSTEM and Administrators are allowed: {sddl:?}");
        }
        let copy = Path::new(&from);
        assert!(copy.parent() == Some(dir.as_path()) && copy.file_name() == path.file_name(), "it ran the copy: {from:?}, not in {}", dir.display());
        // the copy is gone; the output stays, owned by Administrators, readable by the caller and changed by nobody else
        assert_eq!(names(&dir), ["output.txt"], "only the output is left in {}", dir.display());
        let osddl = ps(&format!("(Get-Acl -LiteralPath '{}').GetSecurityDescriptorSddlForm('Owner, Access')", dir.join("output.txt").to_string_lossy().replace('\'', "''")));
        assert!(osddl.starts_with("O:BAD:P"), "owner Administrators, nothing inherited: {osddl}");
        // by SID (SDDL may write a well-known account as an alias, such as LA for the built-in Administrator)
        let rules = ps(&format!(
            "(Get-Acl -LiteralPath '{}').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {{ \"$($_.AccessControlType) $($_.IdentityReference.Value) $([int]$_.FileSystemRights)\" }}",
            dir.join("output.txt").to_string_lossy().replace('\'', "''")
        ));
        let mine = rules.lines().filter(|l| l.split(' ').nth(1) == Some(me.as_str())).collect::<Vec<_>>();
        // Read and Synchronize (0x120089), nothing that writes
        assert!(mine == [format!("Allow {me} {}", 0x120089)], "the caller may read it, nothing more: {rules} ({osddl})");
        assert!(rules.lines().all(|l| !l.starts_with("Allow") || [Some("S-1-5-18"), Some("S-1-5-32-544"), Some(me.as_str())].contains(&l.split(' ').nth(1))), "nobody else: {rules}");
        wipe(&dir);
        // a program that cannot start fails before any prompt: exit 1 with Windows' reason, not "cancelled". A cancel
        // itself cannot be made here, so the same run with the check set to that failure's code (2, file not found)
        // shows the check reaches the Win32Exception that a cancel (1223) would come in
        let (prog, argv) = elevated(Os::Windows, &p, &hash, "zh", &[], &run_id());
        let missing = |argv: &[String], code: &str| {
            let mut a = argv.to_vec();
            let o = a.last_mut().unwrap();
            let line = o.lines().find(|l| l.starts_with("$ps = ")).unwrap().to_string();
            *o = o.replace(&line, "$ps = 'C:\\nonexistent\\airtight\\powershell.exe'").replace("-eq 1223) { $code", &format!("-eq {code}) {{ $code"));
            let o = new_command(Os::Windows, &prog, &a).output().unwrap();
            (o.status.code(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
        };
        let (code, out, err) = missing(&argv, "1223");
        assert!(code == Some(1) && out.trim().is_empty() && !err.trim().is_empty(), "{code:?} {out} {err}");
        let (code, _, err) = missing(&argv, "2");
        assert_eq!(code, Some(1223), "the Win32Exception's code is seen: {err}");
        // the whole way, as the app runs it: the non-elevated launcher fills in the caller, starts the elevated one
        // (runas) and prints the output (only where UAC elevates without a prompt, as on CI runners)
        let no_prompt = ps("$v = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; [int]($v.EnableLUA -eq 0 -or $v.ConsentPromptBehaviorAdmin -eq 0)") == "1";
        if no_prompt {
            let args = ["Up", "it's", "-Config", "auto", "-Apply"].map(String::from);
            let whole = |hash: &str| {
                let id = run_id();
                let (prog, argv) = elevated(Os::Windows, &p, hash, "zh", &args, &id);
                let o = new_command(Os::Windows, &prog, &argv).output().unwrap();
                (o.status.code(), String::from_utf8_lossy(&o.stdout).trim().to_string(), String::from_utf8_lossy(&o.stderr).to_string(), base.join(&id))
            };
            let (code, out, err, d) = whole(&hash);
            assert_eq!((code, out.as_str()), (Some(0), "ran zh Up it's [auto] True \u{597D}"), "through the real launchers: {err}");
            let r = ps(&format!(
                "(Get-Acl -LiteralPath '{}').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {{ $_.IdentityReference.Value }}",
                d.join("output.txt").to_string_lossy().replace('\'', "''")
            ));
            assert!(r.lines().any(|l| l == me), "the non-elevated launcher put the caller's SID in: {r}");
            wipe(&d);
            let (code, out, err, d) = whole(&"0".repeat(64));
            assert!(code == Some(90) && out.contains("拒绝运行") && !out.contains("ran"), "{code:?} {out} {err}");
            wipe(&d);
        } else {
            eprintln!("UAC prompts here: the non-elevated launcher is checked where it does not (CI)");
            assert!(std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true"), "CI runners elevate without a prompt");
        }
        if fresh {
            let t = top.to_string_lossy().replace('\'', "''");
            wipe(&top);
            // a plain folder under Program Files, with the ACL it inherits there (TrustedInstaller full control, Users
            // read, full control for its creator). Where new objects are owned by the Administrators group (an elevated
            // administrator's default) it is for administrators only and not refused; where they are owned by the user
            // who makes them (the built-in Administrator, as on the release workflow's runner), that user owns it and
            // may write it, and it is refused
            ps(&format!("New-Item -ItemType Directory -Path '{t}' | Out-Null; if (-not ((Get-Acl -LiteralPath '{t}').Sddl -match 'S-1-5-80-956008885')) {{ throw 'no TrustedInstaller entry' }}"));
            let admins_own = ps("[Security.Principal.WindowsIdentity]::GetCurrent().Owner.Value") == "S-1-5-32-544";
            let (code, text, _) = run(&hash);
            let sddl = ps(&format!("(Get-Acl -LiteralPath '{t}').GetSecurityDescriptorSddlForm('Owner, Access')"));
            assert_eq!(code, Some(if admins_own { 0 } else { 90 }), "a top folder with Program Files' own ACL, new objects owned by the Administrators group: {admins_own}: {text} ({sddl})");
            wipe(&top);
            // a level that is not for administrators only: refused, nothing written, and nothing in it deleted (not even an old copy)
            let target = path.with_file_name("junction-target");
            let setup = format!(
                "$t = '{t}'; $r = Join-Path $t 'run'; New-Item -ItemType Directory -Force $r | Out-Null; \
                 icacls $t /setowner '*S-1-5-32-544' /T /Q | Out-Null; icacls $t /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /Q | Out-Null"
            );
            let plant = |dir: &str| format!(
                "$o = Join-Path '{dir}' ('0' * 32); New-Item -ItemType Directory -Force $o | Out-Null; Set-Content (Join-Path $o 'keep.ps1') 'x'; \
                 (Get-Item $o).CreationTimeUtc = [DateTime]::UtcNow.AddDays(-2); Set-Content (Join-Path '{dir}' 'keep.txt') 'x'"
            );
            let r = base.to_string_lossy().replace('\'', "''");
            let tg = target.to_string_lossy().replace('\'', "''");
            for (what, change, planted) in [
                ("owned by the user", format!("icacls '{r}' /setowner '*{me}' /Q | Out-Null"), base.clone()),
                ("writable by Users", format!("icacls '{r}' /grant '*S-1-5-32-545:(OI)(CI)M' /Q | Out-Null"), base.clone()),
                ("a junction", format!("Remove-Item -LiteralPath '{r}' -Recurse -Force; New-Item -ItemType Directory -Force '{tg}' | Out-Null; cmd /c mklink /J \"{r}\" \"{tg}\" | Out-Null"), target.clone()),
            ] {
                ps(&setup);
                ps(&change);
                ps(&plant(&planted.to_string_lossy().replace('\'', "''")));
                let (code, text, dir) = run(&hash);
                assert_eq!(code, Some(90), "run\\ {what}: {text}");
                assert!(text.is_empty() && !dir.exists() && !planted.join(dir.file_name().unwrap()).exists(), "run\\ {what}: nothing written ({text})");
                assert!(planted.join("keep.txt").exists() && planted.join("0".repeat(32)).join("keep.ps1").exists(), "run\\ {what}: nothing deleted");
                // the junction itself only (rmdir), never what it points to
                ps(&format!("if ((Get-Item -LiteralPath '{r}' -Force).Attributes -band 'ReparsePoint') {{ cmd /c rmdir \"{r}\" }}; Remove-Item -LiteralPath '{t}' -Recurse -Force"));
            }
            assert!(target.join("keep.txt").exists(), "the junction's target is untouched");
            // under a run\ that is for administrators only: a killed run's copy (two days old) and a finished run's
            // output last written twenty minutes ago are swept; an output written a minute ago (it may not have been read
            // yet), and a run that still holds its copy, are kept
            ps(&setup);
            ps(&plant(&r));
            ps(&format!("Remove-Item -LiteralPath (Join-Path '{r}' 'keep.txt'); \
                         foreach ($n in @(@('f', -20, 'output.txt'), @('e', -1, 'output.txt'), @('d', -20, 'running.ps1'))) {{ $o = Join-Path '{r}' ($n[0] * 32); \
                         New-Item -ItemType Directory $o | Out-Null; $f = Join-Path $o $n[2]; Set-Content $f 'x'; \
                         (Get-Item $f).LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes($n[1]); (Get-Item $o).CreationTimeUtc = [DateTime]::UtcNow.AddMinutes($n[1]) }}"));
            let (code, text, dir) = run(&hash);
            assert_eq!(code, Some(0), "{text}");
            assert!(!base.join("0".repeat(32)).exists() && !base.join("f".repeat(32)).exists(), "the old copy and the old output were swept");
            assert!(base.join("e".repeat(32)).exists() && base.join("d".repeat(32)).join("running.ps1").exists() && dir.join("output.txt").exists(),
                "a recent output, a run still going and this run's output are kept");
            wipe(&top);
        }
        // swapped while it is read and checked: it runs the checked version or refuses, never the other (or
        // fails to read a file being written: exit 1)
        let swap = swapper(&path, good, "Write-Host EVIL\r\n");
        let mut dirs = Vec::new();
        for _ in 0..12 {
            let (code, text, dir) = run(&hash);
            assert!(matches!(code, Some(0 | 1 | 90)) && !text.contains("EVIL"), "{code:?} {text}");
            dirs.push(dir);
        }
        drop(swap);
        for d in &dirs {
            assert!(names(d).iter().all(|n| n == "output.txt"), "no copy left behind in {}", d.display());
            wipe(d);
        }
        let _ = fs::remove_file(&report);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
