#!/bin/bash
# The real-machine checklist (docs: "airtight 2.0 真机验收清单", M1 to M11), run on a hosted macOS runner against
# the installer that the app workflow built. What only a person at a real Mac can see is printed as REAL, not
# passed: Gatekeeper's prompt, the password prompt, the look of the window, the tray icon's menu, a real sleep.
#
# A network change is made by adding an address to lo0 (the guard's network fingerprint includes every IPv4
# address), and a wake by stopping the guard for 45 s (its wall clock jumps, as after a sleep). The runner's own
# card, gateway and routes are never touched.
#
#   MIHOMO=/path/to/mihomo DMG=/path/to/Airtight.dmg bash tests/accept_macos.sh
set -u
cd "$(dirname "$0")/.." || exit 1
: "${MIHOMO:?set MIHOMO to a mihomo binary}" "${DMG:?set DMG to the installer}"
[[ $EUID -ne 0 ]] || { echo "run as a normal user; sudo is used where needed" >&2; exit 1; }
SRC="$PWD/killswitch/macos/airtight.sh"
PROBE="python3 -I $PWD/tests/e2e_probe.py"
W=$(mktemp -d /tmp/airtight-accept.XXXXXX); chmod 755 "$W"
STATE="/Library/Application Support/Airtight"
COPY="$STATE/bin/airtight.sh"
APP=/Applications/Airtight.app
AGENT="$HOME/Library/LaunchAgents/Airtight.plist"
NODE=1.0.0.1; FIRST=1.1.1.1
FAILED=0; REAL=""; CORE_PID=""; U1=""; ALIAS=""; MNT=""

pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; FAILED=1; }
check() { local d=$1; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
real() { printf '  REAL  %s\n' "$1"; REAL="$REAL\n  - $1"; }
not() { ! "$@"; }
quiet() { "$@" >/dev/null 2>&1; }
p() { $PROBE "$@" >/dev/null 2>&1; }
via_core() { curl -s -o /dev/null -m 6 -x http://127.0.0.1:7890 "$1"; }
wait_until() { local n=$1; shift; while (( n-- > 0 )); do "$@" && return 0; sleep 1; done; return 1; }
# The script the app carries (M1 checks it is this commit's, byte for byte) runs everything, as the app does
KS="$W/airtight-macos.sh"
# the logs belong to this user on purpose
# shellcheck disable=SC2024
ks() { sudo AIRTIGHT_LANG=en bash "$KS" "$@" > "$W/ks.log" 2>&1 || { cat "$W/ks.log"; echo "airtight.sh $* failed"; return 1; }; }
auto_is() { local j; j=$(cat "$STATE/selftest.json" 2>/dev/null) || return 1; [[ $j =~ \"why\":\"$1\",\"blocked\":[0-9]+,\"out\":$2 ]]; }
show_auto() { sed 's/^/    selftest.json: /' "$STATE/selftest.json" 2>/dev/null; echo; }
guard_pid() { local g; g=$(pgrep -f 'airtight.sh guard --loop' | head -1); [[ -n $g ]] && echo "$g"; }
app_pids() { pgrep -f "$APP/Contents/MacOS/" ; }
quit_app() { local q; for q in $(app_pids); do kill "$q" 2>/dev/null; done; wait_until 10 not quiet app_pids || pkill -9 -f "$APP/Contents/MacOS/"; }
# the app's windows, from the window server: "layer onscreen" per window (0: a normal window, 25: a menu-bar item)
cat > "$W/wins.swift" <<'SWIFT'
import CoreGraphics
let pid = Int32(CommandLine.arguments[1])!
let all = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] ?? []
for w in all where pid == 0 || (w[kCGWindowOwnerPID as String] as? Int32) == pid {
  let b = w[kCGWindowBounds as String] as? [String: Any] ?? [:]
  print("\(w[kCGWindowLayer as String] as? Int ?? -1) \(w[kCGWindowIsOnscreen as String] as? Bool ?? false)",
        pid == 0 ? "\(w[kCGWindowOwnerName as String] as? String ?? "?") \(b)" : "\(b)")
}
SWIFT
swiftc -O -o "$W/wins" "$W/wins.swift" 2>"$W/swiftc.log" || { cat "$W/swiftc.log"; echo "cannot build the window lister"; }
wins() { local q=$1; [[ -x $W/wins ]] && "$W/wins" "$q"; }
has_window() { wins "$1" | grep -q '^0 true'; }
# a menu-bar item is a small window at the status level (25) or the main menu's (24), at the top of the screen
has_menubar_item() { wins "$1" | grep -qE '^2[45] true'; }

cleanup() {
  quit_app
  launchctl bootout "gui/$(id -u)/Airtight" >/dev/null 2>&1; rm -f "$AGENT"
  [[ -n $ALIAS ]] && sudo ifconfig lo0 -alias "$ALIAS" >/dev/null 2>&1
  sudo pkill -CONT -f 'airtight.sh guard --loop' >/dev/null 2>&1
  sudo AIRTIGHT_LANG=en bash "$KS" helper-uninstall >/dev/null 2>&1
  sudo AIRTIGHT_LANG=en bash "$KS" guard-uninstall >/dev/null 2>&1
  sudo AIRTIGHT_LANG=en bash "$KS" down >/dev/null 2>&1
  [[ -n $U1 ]] && { sudo dscl . -delete "/Users/$U1" >/dev/null 2>&1; sudo dscacheutil -flushcache >/dev/null 2>&1; }
  [[ -n $CORE_PID ]] && sudo kill -9 "$CORE_PID" 2>/dev/null
  [[ -n $MNT ]] && hdiutil detach -quiet "$MNT" >/dev/null 2>&1
  sudo rm -rf "$W"
}
trap cleanup EXIT

echo "M1. Install from the dmg and open the app"
MNT=$(hdiutil attach -nobrowse -readonly "$DMG" | awk -F'\t' '/\/Volumes\//{print $NF; exit}')
check "the dmg mounts ($MNT)" test -d "$MNT/Airtight.app"
check "Airtight.app is copied to /Applications" sudo ditto "$MNT/Airtight.app" "$APP"
hdiutil detach -quiet "$MNT" >/dev/null 2>&1; MNT=""
BIN=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Contents/Info.plist" 2>/dev/null)
BIN="$APP/Contents/MacOS/$BIN"
echo "    $(lipo -archs "$BIN" 2>/dev/null); $(codesign -dv "$APP" 2>&1 | grep -E '^Signature|^TeamIdentifier' | tr '\n' ' ')"
check "one app for Apple silicon and Intel (arm64 and x86_64)" bash -c "lipo -archs '$BIN' | grep -q arm64 && lipo -archs '$BIN' | grep -q x86_64"
check "the app carries this commit's macOS script, byte for byte (the helper needs that)" \
  python3 -I -c 'import sys; sys.exit(open(sys.argv[2],"rb").read() not in open(sys.argv[1],"rb").read())' "$BIN" "$SRC"
cp "$SRC" "$KS"
open "$APP"
check "it opens and keeps running" wait_until 20 quiet app_pids
sleep 5
PID=$(app_pids | head -1)
check "  … with a window on screen" wait_until 10 has_window "$PID"
check "  … and no menu-bar icon (start at login is off by default)" not has_menubar_item "$PID"
quit_app
real "Gatekeeper's prompt for an unsigned app (System Settings > Privacy & Security > Open Anyway)"
real "the Protect page as it looks (CI cannot drive a macOS webview; it is checked in WebKit and Linux/Windows windows)"

echo "M2–M4. On, the leak test, a setting (the same commands the app runs)"
cp "$MIHOMO" "$W/mihomo"; chmod 755 "$W/mihomo"
printf 'mixed-port: 7890\nbind-address: 127.0.0.1\nallow-lan: false\nmode: direct\nlog-level: warning\nipv6: false\ngeo-auto-update: false\n' > "$W/config.yaml"
{ $PROBE established; scutil --dns | awk '/nameserver\[[0-9]+\]/{print $3}' | grep -E '^[0-9.]+$'; } |
  sort -u | grep -vxF -e 1.1.1.1 -e 8.8.8.8 > "$W/keep.txt"
{ cat "$W/keep.txt"; echo $NODE; } > "$W/nodes.txt"
p tcp "$FIRST" 443 || { echo "this runner cannot reach $FIRST; stopping"; exit 1; }
CORE_PID=$(sudo sh -c "'$W/mihomo' -d '$W' > '$W/core.log' 2>&1 & echo \$!")
wait_until 15 via_core https://1.0.0.1/ || { cat "$W/core.log"; echo "the core did not start"; exit 1; }
sudo rm -f "$STATE/policy"
# the runner's own connections go in the nodes file, or the job would lose GitHub; the app runs "up --config auto"
check "on" ks up --nodes "$W/nodes.txt" --allow-lan-dns
sleep 1
check "  status says on" bash -c "sudo AIRTIGHT_LANG=en bash '$KS' status 2>&1 | grep -q 'Status: on'"
check "  an app (this user) cannot reach $FIRST around the proxy" not p tcp "$FIRST" 443
check "  the proxy still works" via_core https://1.1.1.1/
real "the password prompt appears once when turning on from the app"
# shellcheck disable=SC2024
sudo AIRTIGHT_LANG=en bash "$KS" selftest > "$W/st.log" 2>&1; rc=$?
sed -n 's/^== Result/    Result/p' "$W/st.log"
check "M3 leak test: nothing gets out (exit 0)" test "$rc" = 0
check "M4 a setting in one step (policy set trusted-lan on --apply)" ks policy set trusted-lan on --apply
check "  … the policy file says so" grep -q 'trusted-lan' "$STATE/policy"
check "  … and the switch is still on and blocking" not p tcp "$FIRST" 443
check "  turned back (trusted-lan off)" ks policy set trusted-lan off --apply
real "one password prompt per setting change in the app"

echo "M5. Guard and helper (no password for on/off)"
check "guard-install" ks guard-install
check "  the guard is running" wait_until 15 quiet guard_pid
U1=atacc$$
uid=$(dscl . -list /Users UniqueID | awk '$2 > m && $2 < 60000 { m = $2 } END { print m + 1 }')
sudo dscl . -create "/Users/$U1" && sudo dscl . -create "/Users/$U1" UserShell /usr/bin/false &&
  sudo dscl . -create "/Users/$U1" UniqueID "$uid" && sudo dscl . -create "/Users/$U1" PrimaryGroupID 20 &&
  sudo dscl . -create "/Users/$U1" NFSHomeDirectory /var/empty && sudo dscl . -create "/Users/$U1" Password '*'
sudo dscacheutil -flushcache
check "helper-install for a standard user" ks helper-install --user "$U1"
check "  the helper's copy is the app's script, byte for byte, root-owned (the app's own test)" bash -c \
  "test -e '$STATE/helper.json' && cmp -s '$COPY' '$KS' && test \"\$(stat -f %u '$COPY')\" = 0"
as_user() { (cd / && sudo -u "$U1" "$@") >/dev/null 2>&1; }
check "  that user may run the app's 'up --config auto' and 'down' without a password" bash -c \
  "cd / && sudo -u '$U1' sudo -n -l '$COPY' up --config auto >/dev/null && sudo -u '$U1' sudo -n -l '$COPY' down >/dev/null"
check "  … and runs down and status through it" as_user sudo -n "$COPY" down
check "  off: $FIRST reachable again" wait_until 5 p tcp "$FIRST" 443
ks up --nodes "$W/nodes.txt" --allow-lan-dns; sleep 1
check "  on again: blocked" not p tcp "$FIRST" 443
real "the Protect page shows 助手已开启 and turns on/off with no prompt (the app's helper path is checked above with its exact commands)"

echo "M6. A network change brings a leak test by itself"
sudo rm -f "$STATE/selftest.json"
ALIAS=127.0.0.77
sudo ifconfig lo0 alias "$ALIAS"
check "after a network change: a test with why=network, nothing out" wait_until 60 auto_is network 0
show_auto
sudo ifconfig lo0 -alias "$ALIAS"; ALIAS=""
real "a real Wi-Fi off/on (here a new address on lo0 stands in for it)"

echo "M7. A wake brings a leak test by itself"
sleep 12; sudo rm -f "$STATE/selftest.json"
G=$(guard_pid)
sudo kill -STOP "$G"; sleep 45; sudo kill -CONT "$G"
check "after a 45 s stop (the clock jumps as after a sleep): a test with why=wake, nothing out" wait_until 60 auto_is wake 0
show_auto
real "a real sleep of at least a minute (here the guard is stopped and its clock jumps)"

echo "M8. Quitting the proxy keeps the network cut"
sudo kill -9 "$CORE_PID"; CORE_PID=""; sleep 1
check "the proxy is gone" not via_core https://1.0.0.1/
check "  and $FIRST stays blocked" not p tcp "$FIRST" 443

echo "M9. A leak result brings a system notification"
open "$APP"; wait_until 20 quiet app_pids; sleep 5
sudo sh -c 'printf "{\"time\":\"%s\",\"why\":\"rearm\",\"blocked\":0,\"out\":1}\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "/Library/Application Support/Airtight/selftest.json"'
sleep 25
check "the app is still running after reading it" quiet app_pids
found=""
for db in "$(getconf DARWIN_USER_DIR)com.apple.notificationcenter/db2/db" "$HOME/Library/Group Containers/group.com.apple.usernoted/db2/db"; do
  [[ -r $db ]] || continue
  n=$(sqlite3 "$db" "select count(*) from record r join app a on r.app_id = a.app_id where a.identifier like '%airtight%';" 2>/dev/null)
  echo "    $db: $n notification(s) from Airtight"
  [[ ${n:-0} -gt 0 ]] && found=yes
done
if [[ -n $found ]]; then pass "Notification Center holds Airtight's notification"
else real "the notification on screen (Notification Center's records here are not readable, or a first notification waits for a permission answer)"; fi
quit_app

echo "M10. Start at login, hidden, with the menu-bar icon"
mkdir -p "$(dirname "$AGENT")"
# the entry the app writes (auto-launch, LaunchAgent mode): its own path and --background, at load
cat > "$AGENT" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>Airtight</string>
<key>ProgramArguments</key><array><string>$BIN</string><string>--background</string></array>
<key>RunAtLoad</key><true/></dict></plist>
PLIST
launchctl bootstrap "gui/$(id -u)" "$AGENT"
check "loading the login entry starts the app" wait_until 20 quiet app_pids
sleep 5; PID=$(app_pids | head -1)
check "  … with --background" bash -c "ps -o args= -p $PID | grep -q -- --background"
check "  … no window on screen" not has_window "$PID"
check "  … but its menu-bar icon" wait_until 10 has_menubar_item "$PID"
if ! has_menubar_item "$PID"; then
  echo "    its windows:"; wins "$PID" | sed 's/^/      /'
  echo "    windows at levels 24-25:"; wins 0 | grep -E '^2[45] ' | sed 's/^/      /'
  echo "    System Events, menu bar 2 of the app: $(osascript -e "tell application \"System Events\" to get description of every menu bar item of menu bar 2 of (first process whose unix id is $PID)" 2>&1)"
  launchctl bootout "gui/$(id -u)/Airtight" >/dev/null 2>&1; quit_app
  open -n "$APP" --args --background; wait_until 20 quiet app_pids; sleep 8; PID=$(app_pids | head -1)
  echo "    started with open --args --background instead: its windows:"; wins "$PID" | sed 's/^/      /'
fi
launchctl bootout "gui/$(id -u)/Airtight" >/dev/null 2>&1; rm -f "$AGENT"; quit_app
real "the box on the Protect page writes ~/Library/LaunchAgents/Airtight.plist (the same crate's entry is checked on Windows and Linux), a real log out and in, the menu-bar icon's menu"

echo "M11. Off and clean"
check "off" ks down
check "helper-uninstall" ks helper-uninstall
check "guard-uninstall" ks guard-uninstall
sudo dscl . -delete "/Users/$U1" >/dev/null 2>&1; U1=""
check "  no Airtight rules left in pf" test -z "$(sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null)"
check "  no on marker, no sudoers file, no guard" bash -c "test ! -e '$STATE/active' && test ! -e /etc/sudoers.d/airtight && test ! -e /Library/LaunchDaemons/dev.airtight.guard.plist"
check "  no guard process" wait_until 20 not quiet guard_pid
quiet guard_pid && ps -axo pid,ppid,pgid,stat,etime,command | grep -E 'guard --loop|PID' | grep -v grep | sed 's/^/    /' 
check "  no login entry" test ! -e "$AGENT"
sudo rm -f "$STATE/selftest.json" "$STATE/guard.json"
check "  $FIRST reachable again" p tcp "$FIRST" 443

echo
echo "Only a real Mac can show:"; printf "$REAL\n"
[[ $FAILED -eq 0 ]] && echo "ACCEPTANCE (macOS): PASS" || echo "ACCEPTANCE (macOS): FAIL"
exit $FAILED
