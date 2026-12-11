//! A system notification when the guard's automatic leak test finds a way out.
//!
//! The guard (root or SYSTEM) writes selftest.json, world-readable; the app only reads it. A thread looks every
//! 10 s and shows one notification per new result that has something out, including one already there when the
//! app starts. The notification is sent from here only: the page gets no notification permission.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;
use tauri_plugin_notification::NotificationExt;

/// 0: not known yet (both languages), 1: English, 2: Chinese. The Protect page sets it with each status read.
static LANG: AtomicU8 = AtomicU8::new(0);

/// Returns true when it changed, so the caller can keep it for the next start (which may have no window)
pub fn set_lang(lang: Option<&str>) -> bool {
    let v = match lang {
        Some("zh") => 2,
        Some("en") => 1,
        _ => return false,
    };
    LANG.swap(v, Ordering::Relaxed) != v
}

pub fn lang() -> u8 {
    LANG.load(Ordering::Relaxed)
}

#[derive(Debug, PartialEq)]
pub struct Leak {
    pub time: String,
    pub why: String,
    pub out: u64,
}

/// A result worth a notification: something got out, and it is not the one already shown
pub fn new_leak(result: &serde_json::Value, shown: Option<&str>) -> Option<Leak> {
    let out = result.get("out")?.as_u64()?;
    let time = result.get("time")?.as_str()?;
    if out == 0 || shown == Some(time) {
        return None;
    }
    let why = result.get("why").and_then(|w| w.as_str()).filter(|w| matches!(*w, "network" | "wake" | "rearm")).unwrap_or("network");
    Some(Leak { time: time.into(), why: why.into(), out })
}

/// Title and body, in the page's language (both while it is not known)
pub fn text(leak: &Leak, lang: u8) -> (String, String) {
    let en_why = match leak.why.as_str() { "wake" => "after a wake", "rearm" => "after the rules were put back", _ => "after a network change" };
    let zh_why = match leak.why.as_str() { "wake" => "唤醒后", "rearm" => "规则恢复后", _ => "换网络后" };
    let en = format!(
        "The automatic leak test ({en_why}) found {} way(s) out around the proxy. Open Airtight, Protect, to check.",
        leak.out
    );
    let zh = format!("自动实测（{zh_why}）发现 {} 次绕开代理连出去了。打开 Airtight 的“保护与自检”查看。", leak.out);
    match lang {
        2 => ("Airtight：发现泄漏".into(), zh),
        1 => ("Airtight: a leak was found".into(), en),
        _ => ("Airtight: a leak was found · 发现泄漏".into(), format!("{en}\n{zh}")),
    }
}

pub fn watch(app: tauri::AppHandle) {
    let file = crate::killswitch::selftest_file(crate::killswitch::this_os());
    std::thread::spawn(move || {
        let mut shown: Option<String> = None;
        loop {
            let result = std::fs::read_to_string(&file).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
            if let Some(leak) = result.as_ref().and_then(|r| new_leak(r, shown.as_deref())) {
                let (title, body) = text(&leak, LANG.load(Ordering::Relaxed));
                // shown or not (no notification service, or turned off for the app), it is not tried again;
                // the Protect page still shows the warning
                let _ = app.notification().builder().title(title).body(body).show();
                shown = Some(leak.time);
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_new_result_with_something_out_is_shown() {
        let leak = json!({"time":"2026-12-11T04:48:18Z","why":"rearm","blocked":0,"out":1});
        assert_eq!(new_leak(&leak, None), Some(Leak { time: "2026-12-11T04:48:18Z".into(), why: "rearm".into(), out: 1 }));
        assert_eq!(new_leak(&leak, Some("2026-12-11T04:48:18Z")), None, "the same result twice");
        assert!(new_leak(&leak, Some("2026-12-11T04:41:05Z")).is_some(), "a newer result");
        assert_eq!(new_leak(&json!({"time":"t","why":"network","blocked":2,"out":0}), None), None, "nothing out");
        assert_eq!(new_leak(&json!({"why":"network","out":3}), None), None, "no time");
        assert_eq!(new_leak(&json!({"time":"t","out":"3"}), None), None, "not a number");
        assert_eq!(new_leak(&json!({"time":"t","why":"<b>x</b>","out":2}), None).unwrap().why, "network", "an unknown reason");
    }

    #[test]
    fn the_text_follows_the_page_language() {
        let l = Leak { time: "t".into(), why: "wake".into(), out: 2 };
        let (t, b) = text(&l, 2);
        assert!(t.contains("发现泄漏") && b.contains("唤醒后") && b.contains("2 次") && !b.contains("wake"));
        let (t, b) = text(&l, 1);
        assert!(t.ends_with("a leak was found") && b.contains("after a wake") && b.contains("2 way(s)") && !b.contains("唤醒"));
        let (_, b) = text(&l, 0);
        assert!(b.contains("after a wake") && b.contains("唤醒后"));
        let before = lang();
        assert!(!set_lang(Some("fr")) && lang() == before, "an unknown language changes nothing");
    }
}
