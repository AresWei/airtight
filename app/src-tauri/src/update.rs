//! In-app updates, signed.
//!
//! Off unless the build was given an updater public key (`plugins.updater.pubkey`, which the release
//! workflow adds from the repository variable AIRTIGHT_UPDATER_PUBKEY). Then the app looks for a newer
//! release at `latest.json` on GitHub Releases, and installs it only when the download's minisign
//! signature checks out against that key: a changed or substituted file is refused. The private key
//! lives only in the repository's secrets; it never reaches the app or this code.
//! The app checks when the Protect page asks and installs only when the user presses Install.

use base64::Engine;
use serde::Serialize;
use tauri::{AppHandle, Runtime};
use tauri_plugin_updater::UpdaterExt;

/// The public key the build was given, if any
pub fn pubkey<R: Runtime>(app: &AppHandle<R>) -> Option<String> {
    let key = app.config().plugins.0.get("updater")?.get("pubkey")?.as_str()?.trim().to_string();
    (!key.is_empty()).then_some(key)
}

#[derive(Serialize, Default)]
pub struct UpdateInfo {
    /// in-app updates are built in (a public key was given)
    pub configured: bool,
    pub current: String,
    pub available: bool,
    pub version: Option<String>,
    pub notes: Option<String>,
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<UpdateInfo, String> {
    let mut info = UpdateInfo { current: app.package_info().version.to_string(), ..Default::default() };
    if pubkey(&app).is_none() {
        return Ok(info);
    }
    info.configured = true;
    if let Some(u) = app.updater().map_err(|e| e.to_string())?.check().await.map_err(|e| e.to_string())? {
        info.available = true;
        info.version = Some(u.version.clone());
        info.notes = u.body.clone();
    }
    Ok(info)
}

/// Download, check the signature, install, restart. The plugin refuses a file whose signature fails.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    if pubkey(&app).is_none() {
        return Err("in-app updates are not set up in this build".into());
    }
    let u = app
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| e.to_string())?
        .ok_or("no newer version")?;
    u.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
    app.restart();
}

/// The check the updater makes, in the formats Tauri uses: the public key and the .sig file are
/// base64 of minisign's text files. Kept here so the tests can show what a changed file gets.
#[cfg_attr(not(test), allow(dead_code))]
pub fn verify(pubkey_b64: &str, sig_b64: &str, data: &[u8]) -> Result<(), String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let text = |s: &str| -> Result<String, String> {
        String::from_utf8(b64.decode(s.trim()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    };
    let pk = minisign_verify::PublicKey::decode(&text(pubkey_b64)?).map_err(|e| e.to_string())?;
    let sig = minisign_verify::Signature::decode(&text(sig_b64)?).map_err(|e| e.to_string())?;
    pk.verify(data, &sig, true).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (minisign::KeyPair, String) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
        let pk = base64::engine::general_purpose::STANDARD.encode(kp.pk.to_box().unwrap().to_string());
        (kp, pk)
    }

    fn sign(kp: &minisign::KeyPair, data: &[u8]) -> String {
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(data), None, None).unwrap();
        base64::engine::general_purpose::STANDARD.encode(sig.to_string())
    }

    #[test]
    fn a_signed_update_passes() {
        let (kp, pk) = keys();
        let file = b"Airtight_2.0.0_x64-setup.exe".repeat(1000);
        assert_eq!(verify(&pk, &sign(&kp, &file), &file), Ok(()));
    }

    #[test]
    fn a_changed_file_is_refused() {
        let (kp, pk) = keys();
        let file = b"the real installer".repeat(1000);
        let sig = sign(&kp, &file);
        let mut changed = file.clone();
        changed[777] ^= 1;
        assert!(verify(&pk, &sig, &changed).is_err(), "one flipped bit");
        assert!(verify(&pk, &sig, &file[..file.len() - 1]).is_err(), "cut short");
    }

    #[test]
    fn a_file_signed_with_another_key_is_refused() {
        let (_, pk) = keys();
        let (other, _) = keys();
        let file = b"an installer from someone else".to_vec();
        assert!(verify(&pk, &sign(&other, &file), &file).is_err());
    }

    #[test]
    fn garbage_is_refused() {
        let (kp, pk) = keys();
        let file = b"x".to_vec();
        assert!(verify(&pk, "not base64!", &file).is_err());
        assert!(verify("bm90IGEga2V5", &sign(&kp, &file), &file).is_err());
    }

    #[test]
    fn updates_are_off_without_a_key() {
        let conf: tauri::utils::config::Config = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert!(!conf.plugins.0.contains_key("updater"), "the key is added by the release build only");
        assert_eq!(conf.bundle.create_updater_artifacts, tauri::utils::config::Updater::Bool(false));
    }
}
