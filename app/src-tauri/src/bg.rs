//! Optional: start at login and keep running in the tray, so the leak notification (alert.rs) reaches you
//! without the window open. Off by default. On: the app is registered to start at login with --background
//! (no window then), a tray icon opens the window, and closing the window hides it instead of quitting.
//! The login entry is the only record of the choice, so it cannot disagree with what the system does. It is
//! always the user's own (HKCU on Windows, a LaunchAgent under ~/Library, ~/.config/autostart), never one for
//! every user, even when the app happens to run as administrator.

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

pub const ARG: &str = "--background";
const TRAY: &str = "airtight";

/// Started from the login entry: no window until the tray icon is clicked
pub fn started_in_background() -> bool {
    std::env::args().skip(1).any(|a| a == ARG)
}

fn login_entry() -> Result<auto_launch::AutoLaunch, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.display().to_string();
    // an AppImage runs from a temporary mount: the entry must start the AppImage itself
    let path = if cfg!(target_os = "linux") { std::env::var("APPIMAGE").ok().filter(|p| !p.is_empty()).unwrap_or(exe) } else { exe };
    let mut b = auto_launch::AutoLaunchBuilder::new();
    b.set_app_name("Airtight").set_app_path(&path).set_args(&[ARG]);
    #[cfg(windows)]
    b.set_windows_enable_mode(auto_launch::WindowsEnableMode::CurrentUser);
    #[cfg(target_os = "macos")]
    b.set_macos_launch_mode(auto_launch::MacOSLaunchMode::LaunchAgent);
    b.build().map_err(|e| e.to_string())
}

pub fn is_on<R: Runtime>(_app: &AppHandle<R>) -> bool {
    login_entry().and_then(|l| l.is_enabled().map_err(|e| e.to_string())).unwrap_or(false)
}

pub fn show_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// The tray menu's words, in the page's language (both while it is not known)
pub fn labels(lang: u8) -> (&'static str, &'static str) {
    match lang {
        2 => ("打开 Airtight", "退出"),
        1 => ("Open Airtight", "Quit"),
        _ => ("Open Airtight · 打开", "Quit · 退出"),
    }
}

/// The tray icon, made once; with the choice off and the app not started in the background there is none
pub fn tray<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    if app.tray_by_id(TRAY).is_some() {
        return Ok(());
    }
    let (open, quit) = labels(crate::alert::lang());
    let open = MenuItem::with_id(app, "open", open, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", quit, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
    let mut b = TrayIconBuilder::with_id(TRAY).tooltip("Airtight").menu(&menu).show_menu_on_left_click(false);
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.on_menu_event(|app, e| match e.id.as_ref() {
        "open" => show_main(app),
        "quit" => app.exit(0),
        _ => {}
    })
    .on_tray_icon_event(|tray, e| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            show_main(tray.app_handle());
        }
    })
    .build(app)?;
    Ok(())
}

#[tauri::command]
pub fn bg_status(app: AppHandle) -> bool {
    is_on(&app)
}

/// Turn the choice on or off; the answer is what the system now says, not what was asked
#[tauri::command]
pub fn bg_set(app: AppHandle, on: bool) -> Result<bool, String> {
    let l = login_entry()?;
    if on { l.enable() } else { l.disable() }.map_err(|e| e.to_string())?;
    let now = is_on(&app);
    if now {
        tray(&app).map_err(|e| e.to_string())?;
    } else if !started_in_background() {
        let _ = app.remove_tray_by_id(TRAY);
    }
    Ok(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_words_follow_the_page_language() {
        assert_eq!(labels(2), ("打开 Airtight", "退出"));
        assert_eq!(labels(1), ("Open Airtight", "Quit"));
        assert!(labels(0).0.contains("Open") && labels(0).0.contains("打开") && labels(0).1.contains("退出"));
    }
}
