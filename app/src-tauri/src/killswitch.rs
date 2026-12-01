//! The kill switch from the app: on, off, a short pause, and the diagnosis.
//!
//! The three kill switch scripts are compiled into the app. To run one, the app writes it to its data
//! folder and asks the system for administrator rights (UAC on Windows, the password dialog on macOS,
//! polkit on Linux). The elevated shell first checks the file's SHA-256 against the copy compiled in,
//! so a script changed on disk is never run as administrator.
//! Reading whether it is on needs no rights: the scripts keep a world-readable marker.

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

/// Where the scripts keep the on/off marker
pub fn marker(os: Os) -> std::path::PathBuf {
    match os {
        Os::Linux => "/etc/airtight/active".into(),
        Os::MacOs => "/Library/Application Support/Airtight/active".into(),
        Os::Windows => Path::new(&std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("Airtight")
            .join("active"),
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Action {
    Up,
    Down,
    Pause,
    Doctor,
}

impl Action {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "up" => Self::Up,
            "down" => Self::Down,
            "pause" => Self::Pause,
            "doctor" => Self::Doctor,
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
    };
    if action == Action::Up && no_core_direct {
        v.push(if w { "-NoCoreDirect" } else { "--no-core-direct" }.into());
    }
    v
}

/// Single-quote for sh: 'it'\''s'
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Single-quote for PowerShell: 'it''s'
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
                "$p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden \
                 -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{}'; exit $p.ExitCode",
                encode_ps(&inner)
            );
            ("powershell.exe".into(), vec!["-NoProfile".into(), "-NonInteractive".into(), "-WindowStyle".into(), "Hidden".into(), "-Command".into(), outer])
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

/// The PowerShell script Windows runs as administrator
pub fn win_inner(path: &str, hash: &str, lang: &str, args: &[String], out: &str) -> String {
    let call = args.iter().map(|a| ps_quote(a)).collect::<Vec<_>>().join(" ");
    format!(
                "$ErrorActionPreference = 'Stop'; $env:AIRTIGHT_LANG = '{lang}'; $s = {}; $o = {}\n\
                 try {{\n\
                   if ((Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash -ne '{}') {{\n\
                     'Airtight: the kill switch script on disk differs from the one in the app; refusing to run it.' | Out-File -LiteralPath $o -Encoding utf8; exit 90 }}\n\
                   & $s {call} *>&1 | Out-File -LiteralPath $o -Encoding utf8; exit 0\n\
                 }} catch {{ ($_ | Out-String) | Out-File -LiteralPath $o -Append -Encoding utf8; exit 1 }}",
        ps_quote(path),
        ps_quote(out),
        hash.to_uppercase()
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
}

/// Write the script, run it elevated and collect what it printed.
pub fn run(dir: &Path, action: Action, lang: &str, no_core_direct: bool) -> Result<Outcome, String> {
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
        &args(os, action, no_core_direct),
        &out.to_string_lossy(),
    );
    let mut cmd = Command::new(&program);
    cmd.args(&argv);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let result = cmd.output().map_err(|e| match (os, e.kind()) {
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
    Ok(Outcome { ok: result.status.success(), cancelled, output: output.trim().to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripts_are_the_repository_files() {
        assert!(LINUX.starts_with(b"#!/usr/bin/env bash"));
        assert!(MACOS.starts_with(b"#!/usr/bin/env bash") || MACOS.starts_with(b"#!/bin/bash"));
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
        assert_eq!(p, "powershell.exe");
        let outer = a.last().unwrap();
        assert!(outer.contains("-Verb RunAs") && outer.contains("'-EncodedCommand'"));
        let b64 = outer.split("'-EncodedCommand','").nth(1).unwrap().split('\'').next().unwrap();
        assert!(b64.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)));
        assert_eq!(encode_ps("ab"), "YQBiAA==");
        assert_eq!(ps_quote(r"C:\Users\o'neil\a.ps1"), r"'C:\Users\o''neil\a.ps1'");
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
        let (path, hash) = fake("ps1", "param([string]$A, [string]$B) Write-Host \"ran $env:AIRTIGHT_LANG $A $B\"\r\n");
        let p = path.to_string_lossy().to_string();
        let out = path.with_file_name("out.txt").to_string_lossy().to_string();
        let run = |hash: &str| {
            let _ = fs::remove_file(&out);
            let inner = win_inner(&p, hash, "zh", &["Up".into(), "it's".into()], &out);
            let st = Command::new("powershell.exe").args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encode_ps(&inner)])
                .status().unwrap();
            (st.code(), fs::read_to_string(&out).unwrap_or_default().trim_start_matches('\u{feff}').trim().to_string())
        };
        assert_eq!(run(&hash), (Some(0), "ran zh Up it's".to_string()));
        let (code, text) = run(&"0".repeat(64));
        assert_eq!(code, Some(90));
        assert!(text.contains("refusing"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
