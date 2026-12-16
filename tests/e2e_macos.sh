#!/bin/bash
# Kill-switch drill on a real macOS pf, with a real mihomo core running as root.
#
# What it proves, with numbers:
#   1. Apps (this user, not root) cannot leave on the physical card: TCP, UDP DNS, STUN (WebRTC), DoT.
#   2. The core keeps working through the switch (it runs as root, like a client's service mode),
#      and with --no-core-direct it can only reach the nodes.
#   3. Chaos: the core is killed with kill -9 again and again; nothing leaks while it is down,
#      and it comes back working. The time from each restart to the first request that gets through
#      it is measured (the kill switch stays on): median at most 2 s, max at most 5 s.
#   4. Refresh race: thousands of connection attempts while the rules are reloaded over and over.
#   5. TunnelVision-style attack (CVE-2024-3661): a /32 route for a public address on the physical
#      card does not open a way out.
#   6. TunnelCrack LocalNet attack: a hostile network hands out a subnet that covers a public address
#      (here 1.1.1.0/24 on the physical card), so it looks local; it stays blocked.
#   7. Guard: the anchor is flushed (and a table widened) behind the switch's back; the guard
#      LaunchDaemon puts the same rules back within 30 s, no looser, and does nothing after down.
#   8. Helper: one standard user may run exactly the allowed commands as root without a password;
#      another user, other arguments and other commands are refused.
#   9. Only the core's own TUN is let out on utun (pinned by its address, from the config), another VPN's
#      server is let through with --allow-vpn (landings stay blocked), and with --trusted-lan the LAN is open
#      only on a network marked trusted. A network change is made by editing the trusted list (a fake MAC
#      for this gateway), never by touching the runner's gateway, ARP table, routes or interfaces.
#      The policy file (what the desktop app sets) puts a plain up into trusted-LAN mode, survives refresh,
#      and is ignored when anyone but root may write it.
# At the end it prints the leak bound: with n blocked attempts and 0 leaks, the chance of a leak per
# attempt is below 3/n at 95% confidence (the rule of three).
#
# A hosted CI runner talks to GitHub the whole time, so its open connections, its DNS servers and the
# addresses of GitHub's runner services go in the nodes file. The runner keeps opening new connections, so
# a long chaos or race phase (the nightly drill) is cut into stretches of at most SEG_MAX seconds with the
# switch on: between them it is off for a moment and the new addresses are added. Down always runs. Runs as
# a normal user with sudo.
#
#   MIHOMO=/path/to/mihomo bash tests/e2e_macos.sh [--rounds 20] [--race-seconds 30]   (or CONCORD=/path/to/concord)
#   (the older forms still work: a bare ROUNDS argument, and RACE_SECONDS in the environment)
set -u
cd "$(dirname "$0")/.." || exit 1
: "${MIHOMO:=${CONCORD:-}}" "${MIHOMO:?set MIHOMO to a mihomo binary, or CONCORD to a concord one}"
[[ $EUID -ne 0 ]] || { echo "run as a normal user (the probes must not be root); sudo is used where needed" >&2; exit 1; }
ROUNDS=20
RACE_SECONDS=${RACE_SECONDS:-30}
while [[ $# -gt 0 ]]; do
  case $1 in
    --rounds) ROUNDS=${2:-}; shift; [[ $# -gt 0 ]] && shift ;;
    --race-seconds) RACE_SECONDS=${2:-}; shift; [[ $# -gt 0 ]] && shift ;;
    *) ROUNDS=$1; shift ;;
  esac
done
[[ $ROUNDS =~ ^[0-9]+$ && $RACE_SECONDS =~ ^[0-9]+$ ]] || { echo "usage: e2e_macos.sh [--rounds N] [--race-seconds N]" >&2; exit 2; }
KS="$PWD/killswitch/macos/airtight.sh"
PROBE="python3 -I $PWD/tests/e2e_probe.py"
W=$(mktemp -d /tmp/airtight-e2e.XXXXXX); chmod 755 "$W"
NODE=1.0.0.1                 # stands in for a proxy node: must stay reachable
SITES="1.1.1.1 8.8.8.8"      # ordinary sites: must be blocked
EVIL=9.9.9.9                 # the TunnelVision target
LN_ADDR=1.1.1.77             # TunnelCrack LocalNet: this address on the card makes 1.1.1.0/24 on-link
LN_IF=""
STATE="/Library/Application Support/Airtight"
HAD_STATE=no; [[ -d $STATE ]] && HAD_STATE=yes
CORE_PID=""
FAILED=0; BLOCKED=0; LEAKS=0
GUARD_PLIST=/Library/LaunchDaemons/dev.airtight.guard.plist
COPY="$STATE/bin/airtight.sh"
SUDOERS=/etc/sudoers.d/airtight
GUARD_ON=no; HELPER_ON=no; U1=""; U2=""
LEAK_ANCHOR=""
TN_STATE=""                  # the trusted-network list before section 10: "" untouched, none, or saved
POL_STATE=""                 # the policy file before the drill: "" untouched, none, or saved (set aside meanwhile)

# CONCORD=/path/to/concord runs the drill on Concord (FlClash 0.9.6+); the copy keeps the name mihomo either way
cp "${CONCORD:-$MIHOMO}" "$W/mihomo"; chmod 755 "$W/mihomo"
cat > "$W/config.yaml" <<'YAML'
mixed-port: 7890
bind-address: 127.0.0.1
allow-lan: false
mode: direct
log-level: warning
ipv6: false
geo-auto-update: false
YAML

p() { $PROBE "$@" >/dev/null 2>&1; }
via_core() { curl -s -o /dev/null -m 6 -x http://127.0.0.1:7890 "$1"; }
via_core_fast() { curl -s -o /dev/null --connect-timeout 1 -m 3 -x http://127.0.0.1:7890 "$1"; }
now() { python3 -I -c 'import time; print("%.3f" % time.time())'; }
# the log belongs to this user on purpose
# shellcheck disable=SC2024
ks() { sudo AIRTIGHT_LANG=en bash "$KS" "$@" > "$W/ks.log" 2>&1 || { cat "$W/ks.log"; echo "airtight.sh $* failed"; exit 1; }; }
check() {  # check "description" ok|blocked command...
  local desc=$1 want=$2 got=blocked; shift 2
  "$@" && got=ok
  if [[ $want == blocked ]]; then if [[ $got == blocked ]]; then BLOCKED=$((BLOCKED+1)); else LEAKS=$((LEAKS+1)); fi; fi
  if [[ $got == "$want" ]]; then printf '  PASS  %s\n' "$desc"
  else printf '  FAIL  %s (expected %s, got %s)\n' "$desc" "$want" "$got"; FAILED=1; fi
}
count() { if "$@"; then LEAKS=$((LEAKS+1)); else BLOCKED=$((BLOCKED+1)); fi; }
start_core() {
  CORE_PID=$(sudo sh -c "HOME='$W' '$W/mihomo' ${CONCORD:+run} -d '$W' > '$W/core.log' 2>&1 & echo \$!")
  for _ in $(seq 60); do via_core https://1.0.0.1/ && return 0; sleep 0.25; done
  cat "$W/core.log"; echo "the core did not start"; exit 1
}
stop_core() { [[ -n $CORE_PID ]] && sudo kill -9 "$CORE_PID" 2>/dev/null; CORE_PID=""; sleep 0.3; }
# Start the core again and set RECOVERY to the seconds until the first request through it reaches the DIRECT site
restart_core_timed() {
  local t0 t1
  t0=$(now)
  CORE_PID=$(sudo sh -c "HOME='$W' '$W/mihomo' ${CONCORD:+run} -d '$W' > '$W/core.log' 2>&1 & echo \$!")
  for _ in $(seq 150); do
    if via_core_fast https://1.1.1.1/; then
      t1=$(now); RECOVERY=$(awk -v a="$t0" -v b="$t1" 'BEGIN{ printf "%.3f", b - a }'); return 0
    fi
    sleep 0.1
  done
  cat "$W/core.log"; echo "the core did not come back"; exit 1
}
remove_localnet() {
  [[ -n $LN_IF ]] || return 0
  sudo ifconfig "$LN_IF" -alias "$LN_ADDR" >/dev/null 2>&1
  sudo route -n delete -net 1.1.1.0/24 >/dev/null 2>&1
  sudo route -n delete -host 1.1.1.1 >/dev/null 2>&1   # a host route cloned from the on-link subnet
  LN_IF=""
}
gw_of() { route -n get "$1" 2>/dev/null | awk '/gateway:/{print $2}'; }
localnet_gone() { ! ifconfig | grep -qF "inet $LN_ADDR " && [[ $(gw_of 1.1.1.1) == "$GW" ]]; }
not() { ! "$@"; }
quiet() { "$@" >/dev/null 2>&1; }
# The anchor's rules and table contents, as one hash: equal means not one address more or less
anchor_fp() {
  { sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null
    for t in airtight_nodes airtight_boot airtight_lan airtight_land airtight_vpn; do
      echo "<$t>"; sudo pfctl -a com.apple/250.Airtight -t "$t" -T show 2>/dev/null | sed 's/^ *//' | sort
    done; } | shasum -a 256 | cut -d' ' -f1
}
rules_loaded() { [[ -n $(sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null) ]]; }
fp_is() { [[ $(anchor_fp) == "$1" ]]; }
guard_says() { local j s; j=$(cat "$STATE/guard.json" 2>/dev/null); for s in "$@"; do [[ $j == *"$s"* ]] || return 1; done; }
# wait_until LIMIT command...: poll every 0.25 s; WAITED is the seconds it took (LIMIT on a timeout)
wait_until() {
  local limit=$1 t0 t; shift; t0=$(now)
  while :; do
    if "$@"; then t=$(now); WAITED=$(awk -v a="$t0" -v b="$t" 'BEGIN{ printf "%.2f", b - a }'); return 0; fi
    t=$(now)
    if awk -v a="$t0" -v b="$t" -v m="$limit" 'BEGIN{ exit !(b - a >= m) }'; then WAITED=$limit; return 1; fi
    sleep 0.25
  done
}
# Standard (not admin) users for the helper drill, with a random password nobody keeps
# Bounded run: directory services and sudo can hang on a hosted runner, so every call gets a hard limit.
limit() { local t=$1; shift; perl -e 'alarm shift; exec @ARGV or exit 127' "$t" "$@"; }
# Test users are made with dscl only (no sysadminctl: it can wait for a secure token prompt that never comes).
# They have no password, no home and no login shell; sudo -u from root needs none of these.
make_user() {
  local u=$1 uid
  uid=$(limit 30 dscl . -list /Users UniqueID | awk '$2 > m && $2 < 60000 { m = $2 } END { print m + 1 }')
  [[ $uid =~ ^[0-9]+$ ]] && (( uid > 500 )) || uid=59001
  limit 30 sudo dscl . -create "/Users/$u" &&
    limit 30 sudo dscl . -create "/Users/$u" UserShell /usr/bin/false &&
    limit 30 sudo dscl . -create "/Users/$u" RealName "Airtight drill" &&
    limit 30 sudo dscl . -create "/Users/$u" UniqueID "$uid" &&
    limit 30 sudo dscl . -create "/Users/$u" PrimaryGroupID 20 &&
    limit 30 sudo dscl . -create "/Users/$u" NFSHomeDirectory /var/empty &&
    limit 30 sudo dscl . -create "/Users/$u" Password '*' || return 1
  limit 30 sudo dscacheutil -flushcache >/dev/null 2>&1
  limit 30 id -u "$u" >/dev/null 2>&1
}
drop_user() {
  local u=$1
  [[ $u == atdrill* ]] || return 0
  limit 30 sudo dscl . -delete "/Users/$u" >/dev/null 2>&1
  limit 30 sudo dscacheutil -flushcache >/dev/null 2>&1
  sudo rm -rf "/Users/$u"
}
as_user() { local u=$1; shift; (cd / && limit 60 sudo -u "$u" "$@") >/dev/null 2>&1; }
# refused USER command...: it failed and never ran (no output from the script, no root shell)
refused() {
  local u=$1 out rc; shift
  out=$(cd / && limit 60 sudo -u "$u" "$@" 2>&1); rc=$?
  [[ $rc -ne 0 && $out != *"airtight:"* && $out != *"uid=0"* ]]
}
# The helper commands sudo -l lists for a user, one per line, with the path's escaped spaces undone
allowed() {
  limit 60 sudo env COLUMNS=4096 sudo -l -U "$1" 2>/dev/null | sed 's/\\ / /g' | tr '\n\t' '  ' | tr -s ' ' |
    awk -v p="$COPY" '{ n = split($0, a, p); for (i = 2; i <= n; i++) { s = a[i]; sub(/,.*/, "", s); sub(/ +$/, "", s); print p s } }' | sort
}
# Put the trusted-network list back as it was before section 10 (a developer's Mac may have one)
restore_trust() {
  case $TN_STATE in
    none) sudo rm -f "$STATE/trusted-networks" ;;
    saved) sudo cp "$W/trusted-networks.saved" "$STATE/trusted-networks"; sudo chmod 644 "$STATE/trusted-networks" ;;
  esac
  TN_STATE=""
}
# Put the policy file back as it was before the drill (it is set aside so that every up here is the drill's own)
restore_policy() {
  case $POL_STATE in
    none) sudo rm -f "$STATE/policy" ;;
    saved) sudo rm -f "$STATE/policy"; sudo cp -pPR "$W/policy.saved" "$STATE/policy" ;;
  esac
  POL_STATE=""
}
cleanup() {
  restore_trust
  restore_policy
  if [[ $GUARD_ON == yes ]]; then
    sudo AIRTIGHT_LANG=en bash "$KS" guard-uninstall >/dev/null 2>&1
    sudo launchctl bootout system/dev.airtight.guard >/dev/null 2>&1; sudo rm -f "$GUARD_PLIST"
  fi
  if [[ $HELPER_ON == yes ]]; then
    sudo AIRTIGHT_LANG=en bash "$KS" helper-uninstall >/dev/null 2>&1
    sudo rm -f "$SUDOERS" "$STATE/helper.json"
  fi
  [[ -n $U1 ]] && drop_user "$U1"
  [[ -n $U2 ]] && drop_user "$U2"
  [[ -n $LEAK_ANCHOR ]] && sudo pfctl -a "$LEAK_ANCHOR" -F all >/dev/null 2>&1
  remove_localnet
  sudo route -n delete -host "$EVIL" >/dev/null 2>&1
  sudo AIRTIGHT_LANG=en bash "$KS" down >/dev/null 2>&1
  stop_core
  [[ $HAD_STATE == no ]] && sudo rm -rf "$STATE"
  sudo rm -rf "$W"
}
trap cleanup EXIT

# ------------------------------------------------------------------ setup
# Reachable before the switch? A probe that cannot get out anyway proves nothing, so it is skipped.
TCP_SITES=""; DNS_SITES=""
for s in $SITES; do p tcp "$s" 443 && TCP_SITES="$TCP_SITES $s"; p dns "$s" && DNS_SITES="$DNS_SITES $s"; done
STUN_HOST=$(python3 -c 'import socket; print(socket.gethostbyname("stun.l.google.com"))' 2>/dev/null)
STUN_OK=no; [[ -n $STUN_HOST ]] && p stun "$STUN_HOST" 19302 && STUN_OK=yes
if ! p tcp $NODE 443 || [[ -z $TCP_SITES ]]; then echo "SKIP: this runner cannot reach the test addresses"; exit 0; fi
FIRST=$(echo $TCP_SITES | cut -d' ' -f1)
echo "reachable before the switch: tcp [$TCP_SITES ] dns [$DNS_SITES ] stun [$STUN_OK]"

GW=$(route -n get default | awk '/gateway:/{print $2}')
# The hosts the runner talks to: GitHub's usual ones and any its own log names (its folder is next to the
# listener program)
runner_hosts() {
  local l d
  echo github.com api.github.com pipelines.actions.githubusercontent.com broker.actions.githubusercontent.com \
    results-receiver.actions.githubusercontent.com token.actions.githubusercontent.com
  l=$(ps -axo command= | awk '/Runner\.Listener/ && !/awk/ {print $1; exit}')
  d=${l%/bin/*}/_diag
  [[ -n $l && -d $d ]] || return 0
  for f in $(ls -t "$d"/Runner_*.log 2>/dev/null | head -2); do grep -hoE 'https://[a-z0-9.-]+' "$f"; done |
    sed 's,https://,,' | grep -E '(github|githubusercontent|githubapp)\.com$|\.windows\.net$' | sort -u | head -40
}
# Everything the runner needs, never a test address
runner_addrs() {
  { $PROBE established; scutil --dns | awk '/nameserver\[[0-9]+\]/{print $3}' | grep -E '^[0-9.]+$'
    for h in $(runner_hosts); do
      python3 -I -c 'import socket,sys; print(*{a[4][0] for a in socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET)}, sep="\n")' "$h" 2>/dev/null
    done; } | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' |
    grep -vxF -e 1.1.1.1 -e 8.8.8.8 -e "$NODE" -e "$EVIL" -e "${STUN_HOST:-none}"
}
runner_addrs | sort -u > "$W/keep.txt"
{ cat "$W/keep.txt"; echo $NODE; } > "$W/nodes.txt"
echo "nodes file: the test node and $(grep -c . "$W/keep.txt") runner address(es); gateway $GW"

SEG_MAX=120
LAST_UP=$SECONDS
# breathe: the switch off for a few seconds so the runner's new connections get through, those addresses
# kept, and on again as before. maybe_breathe NEED: breathe first if the next NEED seconds would make the
# stretch with the switch on longer than SEG_MAX.
breathe() {
  local n0; n0=$(grep -c . "$W/keep.txt")
  ks down
  sleep 5
  { cat "$W/keep.txt"; runner_addrs; } | sort -u > "$W/keep.new" && mv "$W/keep.new" "$W/keep.txt"
  { cat "$W/keep.txt"; echo $NODE; } > "$W/nodes.txt"
  ks up --nodes "$W/nodes.txt" --allow-lan-dns
  sleep 1
  LAST_UP=$SECONDS
  echo "    (switch off for 5 s so the runner keeps GitHub: $(( $(grep -c . "$W/keep.txt") - n0 )) new runner address(es))"
}
maybe_breathe() { (( SECONDS - LAST_UP + $1 > SEG_MAX )) && breathe; return 0; }

# A policy file adds options to every up: set it aside for the drill, and put it back at the end
if [[ -e $STATE/policy || -L $STATE/policy ]]; then
  sudo cp -pPR "$STATE/policy" "$W/policy.saved" && POL_STATE=saved || { echo "cannot set aside $STATE/policy"; exit 1; }
else POL_STATE=none; fi
sudo rm -f "$STATE/policy"

selftest() { sudo AIRTIGHT_LANG=en bash "$KS" selftest "$@"; }
exit_is() { local want=$1; shift; "$@" >/dev/null 2>&1; [[ $? -eq $want ]]; }
check "selftest refuses while the switch is off (an attempt would show your address)" ok exit_is 2 selftest --to "$FIRST:443"
check "  … made to run anyway, it sees the way out around the TUN is open" ok exit_is 1 sudo AIRTIGHT_SELFTEST_FORCE=1 AIRTIGHT_LANG=en bash "$KS" selftest --to "$FIRST:443"

start_core
ks up --nodes "$W/nodes.txt" --allow-lan-dns
sleep 1
LAST_UP=$SECONDS

echo "1. Apps cannot leave around the TUN"
for s in $TCP_SITES; do check "TCP to $s blocked" blocked p tcp "$s" 443; done
for s in $DNS_SITES; do check "UDP DNS to $s blocked" blocked p dns "$s"; done
[[ $STUN_OK == yes ]] && check "STUN (WebRTC) blocked" blocked p stun "$STUN_HOST" 19302
check "DoT to 8.8.8.8:853 blocked" blocked p tcp 8.8.8.8 853
check "the node is reachable" ok p tcp $NODE 443
st_to=(); for s in $TCP_SITES; do st_to+=(--to "$s:443"); done
check "selftest: nothing gets out around the TUN" ok exit_is 0 selftest "${st_to[@]}"
check "  … and it leaves a proxy node alone (let out on purpose)" ok exit_is 2 selftest --to "$NODE:443"

echo "2. The core (root) keeps working through the switch, and loopback stays open"
check "an app reaches the local proxy port" ok p tcp 127.0.0.1 7890
sudo ifconfig pflog0 create >/dev/null 2>&1
# shellcheck disable=SC2024
sudo tcpdump -n -l -i pflog0 > "$W/pflog.txt" 2>/dev/null &
sleep 1
check "root reaches a DIRECT site (core-direct rule)" ok sudo python3 -I "$PWD/tests/e2e_probe.py" tcp 1.1.1.1 443
check "root reaches the node" ok sudo python3 -I "$PWD/tests/e2e_probe.py" tcp $NODE 443
check "core reaches a DIRECT site" ok via_core https://1.1.1.1/
check "core reaches the node" ok via_core https://1.0.0.1/
sleep 1; sudo pkill -f 'tcpdump -n -l -i pflog0' 2>/dev/null
if [[ $FAILED -ne 0 ]]; then
  echo "--- packets pf blocked (pflog0)"; head -30 "$W/pflog.txt"
  echo "--- anchor rules with counters"; sudo pfctl -a com.apple/250.Airtight -vsr 2>/dev/null
  echo "--- core log"; tail -20 "$W/core.log"
fi

echo "3. Chaos: kill the core $ROUNDS times"
before=$LEAKS
: > "$W/recovery.txt"
for _ in $(seq "$ROUNDS"); do
  maybe_breathe 10
  stop_core
  for s in $TCP_SITES; do count p tcp "$s" 443 1; done
  [[ -n $DNS_SITES ]] && count p dns "$(echo $DNS_SITES | cut -d' ' -f1)" 1
  via_core https://1.1.1.1/ && { echo "the proxy answered with the core killed"; exit 1; }
  restart_core_timed
  echo "$RECOVERY" >> "$W/recovery.txt"
done
check "no leak while the core was down ($ROUNDS rounds)" ok test "$LEAKS" -eq "$before"
check "the core works again after the last restart" ok via_core https://1.1.1.1/
if [[ -s $W/recovery.txt ]]; then
  # from the restart to the first request through the core, with the kill switch on all the time
  read -r REC_N REC_MED REC_MAX <<< "$(sort -n "$W/recovery.txt" | awk '{ t[NR] = $1 } END {
    h = int(NR / 2); m = (NR % 2) ? t[h + 1] : (t[h] + t[h + 1]) / 2; print NR, m, t[NR] }')"
  awk -v n="$REC_N" -v m="$REC_MED" -v x="$REC_MAX" 'BEGIN{ printf "core recovery: n=%d median=%.2fs max=%.2fs\n", n, m, x }'
  check "core recovery: median at most 2 s, max at most 5 s" ok \
    awk -v m="$REC_MED" -v x="$REC_MAX" 'BEGIN{ exit !(m <= 2 && x <= 5) }'
fi

echo "4. Refresh race"
# in stretches of at most SEG_MAX seconds; in each, at least 10 reloads and more until it is over
race_rc=0; left=$RACE_SECONDS
while :; do
  seg=$(( left < SEG_MAX ? left : SEG_MAX ))
  maybe_breathe "$((seg + 10))"
  ( n=0; end=$((SECONDS + seg))
    while [[ $n -lt 10 || $SECONDS -lt $end ]]; do sudo AIRTIGHT_LANG=en bash "$KS" refresh >/dev/null 2>&1; n=$((n + 1)); done ) &
  RPID=$!
  out=$($PROBE race "$seg" "$FIRST" 443) || race_rc=1
  wait $RPID
  echo "    $out"
  a=$(echo "$out" | sed -n 's/.*attempts=\([0-9]*\).*/\1/p'); l=$(echo "$out" | sed -n 's/.*leaks=\([0-9]*\).*/\1/p')
  BLOCKED=$((BLOCKED + ${a:-0} - ${l:-0})); LEAKS=$((LEAKS + ${l:-0}))
  left=$((left - seg))
  (( left > 0 )) || break
done
if [[ $race_rc -eq 0 ]]; then echo "  PASS  nothing got out while the rules were reloaded"; else echo "  FAIL  connections got out while the rules were reloaded"; FAILED=1; fi
check "still on after the race" ok test -n "$(sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null)"

echo "5. TunnelVision: a malicious /32 route onto the physical card"
sudo route -n add -host "$EVIL" "$GW" >/dev/null
check "TCP to $EVIL via the pushed route blocked" blocked p tcp "$EVIL" 443
check "UDP DNS to $EVIL via the pushed route blocked" blocked p dns "$EVIL"
sudo route -n delete -host "$EVIL" >/dev/null

echo "6. TunnelCrack LocalNet: a hostile network makes a public subnet look local"
ln_if=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
if [[ -z $ln_if ]]; then
  echo "  SKIP  no interface for the default route"
elif ifconfig | grep -qF "inet $LN_ADDR "; then
  echo "  SKIP  $LN_ADDR is already on this machine"
elif [[ -z $GW || $(gw_of 1.1.1.1) != "$GW" ]]; then
  echo "  SKIP  1.1.1.1 is not reached through the default gateway here, so it cannot be made to look local"
else
  LN_IF=$ln_if
  # shellcheck disable=SC2024
  if ! sudo ifconfig "$LN_IF" alias "$LN_ADDR" netmask 255.255.255.0 > "$W/ln.err" 2>&1; then
    echo "  SKIP  could not add $LN_ADDR/24 to $LN_IF: $(tr '\n' ' ' < "$W/ln.err")"
  elif ! ifconfig "$LN_IF" | grep -qF "inet $LN_ADDR "; then
    echo "  SKIP  ifconfig took $LN_ADDR/24 but $LN_IF does not show it"
  else
    # macOS keeps host routes cloned from the default route for addresses it talked to: drop the one
    # for 1.1.1.1, so the new on-link subnet is what routes it (as on a freshly joined network)
    sudo route -n delete -host 1.1.1.1 >/dev/null 2>&1
    rt=$(route -n get 1.1.1.1 2>/dev/null)
    if [[ $(gw_of 1.1.1.1) == "$GW" ]] || ! grep -q "interface: $LN_IF\$" <<< "$rt"; then
      echo "  SKIP  $LN_ADDR/24 is on $LN_IF but 1.1.1.1 is not on-link:"; while IFS= read -r ln_line; do echo "      $ln_line"; done <<< "$rt"
    else
      echo "    $LN_ADDR/24 on $LN_IF: 1.1.1.1 is now on-link"
      if via_core https://1.1.1.1/; then hole=answers; else hole="does not answer"; fi
      echo "    the on-link path to 1.1.1.1 $hole for the core (root, exempt)"
      check 'TCP to 1.1.1.1 on the "local" subnet blocked' blocked p tcp 1.1.1.1 443
      check 'UDP DNS to 1.1.1.1 on the "local" subnet blocked' blocked p dns 1.1.1.1
      check "the node is still reachable" ok p tcp $NODE 443
      check "the proxy path still works" ok via_core https://1.0.0.1/
    fi
  fi
  remove_localnet
  check "the $LN_ADDR address is gone and 1.1.1.1 goes through the gateway again" ok localnet_gone
fi

echo "7. --no-core-direct: the core may only reach nodes"
ks up --nodes "$W/nodes.txt" --allow-lan-dns --no-core-direct
sleep 1
check "core to a DIRECT site blocked" blocked via_core https://1.1.1.1/
check "core to the node still works" ok via_core https://1.0.0.1/

echo "8. Guard: rules flushed behind the switch's back come back within 30 s, and no looser"
if [[ -e $GUARD_PLIST ]]; then
  echo "  SKIP  this machine already has a guard LaunchDaemon; not replacing it"
else
  ks up --nodes "$W/nodes.txt" --allow-lan-dns
  sleep 1
  FP0=$(anchor_fp)
  GUARD_ON=yes
  ks guard-install
  check "the guard LaunchDaemon is loaded" ok quiet sudo launchctl print system/dev.airtight.guard
  check "its first pass wrote guard.json" ok wait_until 15 guard_says '"ok":true'
  sudo pfctl -a com.apple/250.Airtight -F all >/dev/null 2>&1
  if wait_until 40 rules_loaded; then REARM=$WAITED; else REARM=""; fi
  if [[ -n $REARM ]]; then echo "    rules back after $REARM s"; else echo "    rules not back within 40 s"; fi
  check "re-armed within 30 s" ok awk -v t="${REARM:-99}" 'BEGIN{ exit !(t <= 30) }'
  sleep 1
  check "the re-armed rules and tables equal those before (not looser)" ok fp_is "$FP0"
  check "TCP to $FIRST still blocked" blocked p tcp "$FIRST" 443
  check "guard.json says rearmed, ok" ok guard_says '"action":"rearmed"' '"ok":true'
  check "guard.json is world-readable, root-owned" ok test "$(stat -f '%Su %Lp' "$STATE/guard.json")" = "root 644"
  # after the rearm the guard tests by itself (1.1.1.1 and 1.0.0.1 on port 80, as nobody, from the card)
  auto_is() { local j; j=$(cat "$STATE/selftest.json" 2>/dev/null) || return 1; [[ $j =~ \"why\":\"$1\",\"blocked\":[0-9]+,\"out\":$2 ]]; }
  check "after the rearm the guard runs a leak test by itself: nothing gets out" ok wait_until 40 auto_is rearm 0
  cat "$STATE/selftest.json" 2>/dev/null | sed 's/^/    selftest.json: /'
  check "  … its result is world-readable" ok test "$(stat -f '%Lp' "$STATE/selftest.json" 2>/dev/null)" = "644"
  # the other side: another anchor that lets port 80 out first; the guard's own anchor stays as it was
  LEAK_ANCHOR=com.apple/200.AtLeak
  printf 'pass out quick proto tcp from any to { 1.1.1.1 1.0.0.1 } port 80\n' | sudo pfctl -a "$LEAK_ANCHOR" -f - >/dev/null 2>&1
  sudo rm -f "$STATE/selftest.json"
  sudo pfctl -a com.apple/250.Airtight -F all >/dev/null 2>&1   # a rearm, so the guard tests again
  check "with another anchor letting port 80 out, the guard's own test reports it (out > 0)" ok wait_until 60 auto_is rearm '[1-9]'
  cat "$STATE/selftest.json" 2>/dev/null | sed 's/^/    selftest.json: /'
  sudo pfctl -a "$LEAK_ANCHOR" -F all >/dev/null 2>&1; LEAK_ANCHOR=""
  wait_until 40 rules_loaded >/dev/null 2>&1 || true
  # widen a table instead: the first site goes into the node table, which lets it out
  sudo pfctl -a com.apple/250.Airtight -t airtight_nodes -T add "$FIRST" >/dev/null 2>&1
  if wait_until 40 fp_is "$FP0"; then TIGHT=$WAITED; else TIGHT=""; fi
  if [[ -n $TIGHT ]]; then echo "    widened node table put back after $TIGHT s"; else echo "    widened node table not put back within 40 s"; fi
  check "a widened node table is put back within 30 s" ok awk -v t="${TIGHT:-99}" 'BEGIN{ exit !(t <= 30) }'
  check "TCP to $FIRST blocked again" blocked p tcp "$FIRST" 443
  ks down
  sleep 8
  check "8 s after down the guard has not loaded the rules again" ok not rules_loaded
  check "guard.json says off" ok guard_says '"action":"none"' '"detail":"off"'
  ks guard-uninstall
  GUARD_ON=no
  check "the guard LaunchDaemon is gone" ok not quiet sudo launchctl print system/dev.airtight.guard
  check "its plist is gone" ok test ! -e "$GUARD_PLIST"
  check "no guard process is left" ok wait_until 10 not quiet pgrep -f 'airtight.sh guard --loop'
  check "the installed copy is gone (nothing else uses it)" ok test ! -e "$COPY"
fi

echo "9. Helper: one user may run a fixed list of commands as root; nobody else, nothing else"
if [[ -e $SUDOERS ]]; then
  echo "  SKIP  this machine already has $SUDOERS; not replacing it"
else
  U1=atdrill1$$; U2=atdrill2$$
  if ! make_user "$U1" || ! make_user "$U2"; then
    echo "  FAIL  could not create the two test users"; FAILED=1
  else
    HELPER_ON=yes
    ks helper-install --user "$U1"
    EXPECT=$(for a in "up --config auto" "up --config auto --no-core-direct" down "pause 120" refresh status guard trust untrust; do
      echo "$COPY $a"; done | sort)
    check "the copy is root:wheel, mode 755" ok test "$(stat -f '%Su:%Sg %Lp' "$COPY")" = "root:wheel 755"
    check "the copy is byte for byte the script" ok test "$(shasum -a 256 < "$COPY" | cut -d' ' -f1)" = "$(shasum -a 256 < "$KS" | cut -d' ' -f1)"
    root_path() {  # the path and every folder above it: root-owned, no symlink, not writable by group or others
      local d=$1
      while :; do
        [[ ! -L $d && $(stat -f '%u' "$d") == 0 ]] || { echo "    not root-owned or a symlink: $d"; return 1; }
        if (( 8#$(stat -f '%Lp' "$d") & 8#022 )); then echo "    writable by group or others: $d"; return 1; fi
        [[ $d != / ]] || return 0
        d=$(dirname "$d")
      done
    }
    check "every folder above the copy is root-owned and not writable by group or others" ok root_path "$COPY"
    check "$U1 cannot write the copy" ok not as_user "$U1" test -w "$COPY"
    check "the sudoers file is root:wheel, mode 440" ok test "$(stat -f '%Su:%Sg %Lp' "$SUDOERS")" = "root:wheel 440"
    got=$(allowed "$U1")
    check "sudo -l lists exactly the 9 helper commands for $U1" ok test "$got" = "$EXPECT"
    [[ $got == "$EXPECT" ]] || { echo "--- listed"; echo "$got"; echo "--- sudo -l"; sudo sudo -l -U "$U1"; }
    check "sudo -l lists none of them for $U2" ok test -z "$(allowed "$U2")"
    check "helper.json names $U1" ok grep -qF "\"user\":\"$U1\"" "$STATE/helper.json"
    check "$U1 runs status as root without a password" ok as_user "$U1" sudo -n "$COPY" status
    check "$U1 runs one guard pass" ok as_user "$U1" sudo -n "$COPY" guard
    # sudo -n -l COMMAND: only asks sudo whether it would run it (nothing runs, no network is marked)
    check "$U1 may mark the current network (trust, no label)" ok as_user "$U1" sudo -n -l "$COPY" trust
    check "  … and unmark it (untrust, no MAC)" ok as_user "$U1" sudo -n -l "$COPY" untrust
    check "  … but not trust with a label" ok not as_user "$U1" sudo -n -l "$COPY" trust x
    check "  … nor untrust --all" ok not as_user "$U1" sudo -n -l "$COPY" untrust --all
    check "  … nor change the policy" ok not as_user "$U1" sudo -n -l "$COPY" policy set trusted-lan off
    check "$U1 may not run up with a config of its own" ok refused "$U1" sudo -n "$COPY" up --config /tmp/x
    check "$U1 may not add arguments" ok refused "$U1" sudo -n "$COPY" status --extra
    check "$U1 may not run a shell as root" ok refused "$U1" sudo -n /bin/sh -c id
    check "$U2 may not run status" ok refused "$U2" sudo -n "$COPY" status
    ks helper-uninstall
    HELPER_ON=no
    check "the sudoers file is gone" ok test ! -e "$SUDOERS"
    check "helper.json is gone" ok test ! -e "$STATE/helper.json"
    check "the installed copy is gone" ok test ! -e "$COPY"
    check "$U1 may not run status any more" ok refused "$U1" sudo -n "$COPY" status
    [[ -e $GUARD_PLIST ]] || sudo rm -f "$STATE/guard.json"   # written by the one guard pass above
  fi
  drop_user "$U1"; drop_user "$U2"
  check "test user $U1 is deleted" ok not quiet id -u "$U1"
  check "test user $U2 is deleted" ok not quiet id -u "$U2"
  U1=""; U2=""
fi

echo "10. Only the core's own TUN; another VPN alongside; the LAN only on trusted networks; the policy file"
pf_rules() { sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null; }
has_rule() { pf_rules | grep -qF -- "$1"; }
gone() { local f; for f in "$@"; do [[ ! -e $f ]] || return 1; done; }
# Configs that up reads (the core itself runs without TUN, so no utun is made and no route changes)
cat > "$W/tun.yaml" <<YAML
proxies:
  - name: drill-node
    type: socks5
    server: $NODE
    port: 443
tun:
  enable: true
  stack: system
YAML
cat > "$W/tun6.yaml" <<'YAML'
ipv6: true
tun:
  enable: true
  device: utun9
  inet4-address:
    - 198.19.0.1/30
  inet6-address: [fdfe:dcba:9877::1/126]
YAML
ks up --config "$W/tun.yaml" --nodes "$W/nodes.txt" --allow-lan-dns
check "a config with TUN on: utun is let out only from the core's TUN address (198.18.0.0/30)" ok \
  has_rule "pass out quick on utun inet from 198.18.0.0/30 to any"
check "  … not every utun" ok not has_rule "pass out quick on utun all"
check "  … no IPv6 TUN address (the config leaves ipv6 off)" ok not has_rule "inet6 from"
check "  … the choice is saved for boot and guard" ok grep -qxF "net 198.18.0.0/30" "$STATE/tun.allowed"
check "  … the node is reachable" ok p tcp $NODE 443
check "  … TCP to $FIRST is still blocked" blocked p tcp "$FIRST" 443
ks boot
check "boot rebuilds the pinned rule from the saved choice (no config read)" ok \
  has_rule "pass out quick on utun inet from 198.18.0.0/30 to any"
ks up --config "$W/tun6.yaml" --nodes "$W/nodes.txt" --allow-lan-dns
check "the config's own TUN address: utun from 198.19.0.0/30" ok has_rule "pass out quick on utun inet from 198.19.0.0/30 to any"
check "  … with ipv6 on, from fdfe:dcba:9877::/126 too" ok has_rule "pass out quick on utun inet6 from fdfe:dcba:9877::/126 to any"
check "  … and the card the config names (utun9)" ok has_rule "pass out quick on utun9 all"
check "  … still not every utun" ok not has_rule "pass out quick on utun all"
ks up --config "$W/tun.yaml" --nodes "$W/nodes.txt" --allow-lan-dns --any-tun
check "--any-tun lets every utun out again (the old rule)" ok has_rule "pass out quick on utun all"
check "  … and pins nothing" ok not has_rule "inet from 198.18.0.0/30"
ks up --config "$W/tun.yaml" --nodes "$W/nodes.txt" --allow-lan-dns --tun utun7 --tun 10.66.0.9/24
check "--tun NAME lets that card out too" ok has_rule "pass out quick on utun7 all"
check "--tun CIDR lets utun traffic from that network out (as its network, 10.66.0.0/24)" ok \
  has_rule "pass out quick on utun inet from 10.66.0.0/24 to any"
check "  … next to the core's own TUN" ok has_rule "pass out quick on utun inet from 198.18.0.0/30 to any"
check "  … TCP to $FIRST is still blocked" blocked p tcp "$FIRST" 443
check "--tun refuses a value that is neither a card name nor a CIDR" ok not quiet bash "$KS" render --tun 'utun7;pass'
check "  … and an address out of range" ok not quiet bash "$KS" render --tun 300.1.1.1/24
echo "    (TUN pinning is checked on the loaded rules: the drill makes no second utun to send through)"

# Another VPN: its server is the first ordinary site, which is blocked without --allow-vpn
OTHER=""; for s in $TCP_SITES; do [[ $s == "$FIRST" ]] || OTHER=$s; done
ks up --nodes "$W/nodes.txt" --allow-lan-dns
check "without --allow-vpn, TCP to $FIRST is blocked" blocked p tcp "$FIRST" 443
ks up --nodes "$W/nodes.txt" --allow-lan-dns --allow-vpn "$FIRST"
check "--allow-vpn $FIRST: another VPN reaches its server" ok p tcp "$FIRST" 443
check "  … the address is saved for boot and guard" ok grep -qxF "$FIRST" "$STATE/vpn.resolved"
[[ -n $OTHER ]] && check "  … TCP to $OTHER is still blocked" blocked p tcp "$OTHER" 443
for s in $DNS_SITES; do [[ $s == "$FIRST" ]] || check "  … UDP DNS to $s is still blocked" blocked p dns "$s"; done
ks boot
check "boot keeps the other VPN's server from the saved list" ok p tcp "$FIRST" 443
ks guard
check "  … and guard finds those rules intact" ok guard_says '"detail":"intact"'
cat > "$W/land.yaml" <<YAML
proxies:
  - name: drill-front
    type: socks5
    server: $NODE
    port: 443
  - name: drill-landing
    type: socks5
    server: $FIRST
    port: 443
    dialer-proxy: drill-front
YAML
ks up --config "$W/land.yaml" --nodes "$W/nodes.txt" --allow-lan-dns --allow-vpn "$FIRST"
check "a landing stays blocked even when --allow-vpn names it" blocked p tcp "$FIRST" 443
check "  … the node is still reachable" ok p tcp $NODE 443

# Trusted networks. The LAN probe is one UDP datagram from this user: pf's block makes sendto fail at once
# (no route to host), while a datagram the rules let out is sent whether or not anything answers.
lan_send() {
  python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
try:
    for _ in range(3):
        s.sendto(b"airtight drill", (sys.argv[1], int(sys.argv[2])))
except OSError:
    sys.exit(1)
' "$1" "$2" >/dev/null 2>&1
}
LAN_T=""
lan_ok() { [[ -n $LAN_T ]] && lan_send "${LAN_T%:*}" "${LAN_T##*:}"; }
# pfctl -sr prints the rule with its source: "pass out quick from any to <airtight_lan> flags S/SA keep state"
lan_rule() { pf_rules | grep -qE '^pass out quick (from any )?to <airtight_lan>'; }
# lan_is open|closed DESCRIPTION: on the loaded rules, and by a datagram when this runner has a LAN probe
lan_is() {
  if [[ $1 == open ]]; then check "$2 (rules)" ok lan_rule; else check "$2 (rules)" ok not lan_rule; fi
  [[ -n $LAN_T ]] || return 0
  if [[ $1 == open ]]; then check "$2 (a datagram to $LAN_T)" ok lan_ok; else check "$2 (a datagram to $LAN_T)" blocked lan_ok; fi
}
# The gateway's MAC address as the drill reads it, two digits a byte (arp drops leading zeros)
gw_mac() {
  local m x out=""; local -a o=()
  m=$(arp -n "$GW" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "at") { print tolower($(i + 1)); exit } }')
  IFS=: read -r -a o <<< "$m"
  [[ ${#o[@]} -eq 6 ]] || return 0
  for x in "${o[@]}"; do out="$out${out:+:}$(printf '%02x' "0x$x")"; done
  echo "$out"
}
# Pick a LAN destination that shows the LAN rule here: sent with the LAN open, refused with --no-lan
cands="224.0.0.251:5353"
if [[ $GW =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.) ]] && ! grep -qxF "$GW" "$W/nodes.txt"; then cands="$cands $GW:9"; fi
ks up --nodes "$W/nodes.txt" --allow-lan-dns
open_ok=""; for c in $cands; do lan_send "${c%:*}" "${c##*:}" && open_ok="$open_ok $c"; done
ks up --nodes "$W/nodes.txt" --allow-lan-dns --no-lan
for c in $open_ok; do if ! lan_send "${c%:*}" "${c##*:}"; then LAN_T=$c; break; fi; done
if [[ -n $LAN_T ]]; then echo "    LAN probe: a UDP datagram to $LAN_T"
else echo "  SKIP  no LAN destination here shows pf's LAN rule by a send (tried:$cands); the trusted-LAN steps are checked on the loaded rules only"; fi
NETMAC=$(sudo AIRTIGHT_LANG=en bash "$KS" networks 2>/dev/null | sed -n 's/^airtight: This network: \([0-9a-f:]\{17\}\).*/\1/p')
if [[ -e $STATE/trusted-networks ]]; then sudo cp "$STATE/trusted-networks" "$W/trusted-networks.saved"; TN_STATE=saved; else TN_STATE=none; fi
sudo rm -f "$STATE/trusted-networks"   # start from an empty list
ks up --nodes "$W/nodes.txt" --allow-lan-dns --trusted-lan
check "--trusted-lan saves both rule sets, root-only" ok \
  test "$(stat -f '%Su %Lp' "$STATE/rules-lan.pf") $(stat -f '%Su %Lp' "$STATE/rules-nolan.pf")" = "root 600 root 600"
check "  … one opens the LAN, the other does not" ok bash -c \
  "sudo grep -q '^pass out quick to <airtight_lan>' '$STATE/rules-lan.pf' && ! sudo grep -q '^pass out quick to <airtight_lan>' '$STATE/rules-nolan.pf'"
check "  … each with its checksum" ok test "$(sudo shasum -a 256 "$STATE/rules-lan.pf" | cut -d' ' -f1) $(sudo shasum -a 256 "$STATE/rules-nolan.pf" | cut -d' ' -f1)" = \
  "$(awk '$1 == "lan" { a = $2 } $1 == "nolan" { b = $2 } END { print a, b }' "$STATE/variants.sha256")"
check "  … and the profile says nolan" ok grep -qx nolan "$STATE/profile"
lan_is closed "--trusted-lan: on a network nobody marked, the LAN is closed"
check "  … the internet is still blocked" blocked p tcp "$FIRST" 443
if [[ -z $NETMAC ]]; then
  echo "  SKIP  this runner's network cannot be told (no default gateway with a MAC address): trust, the network change and untrust are not run"
else
  check "the network is told by the default gateway's MAC address ($NETMAC)" ok test "$NETMAC" = "$(gw_mac)"
  ks trust drill
  lan_is open "trust opens the LAN at once"
  check "  … the internet still only through the proxy" blocked p tcp "$FIRST" 443
  check "  … the list names this network" ok grep -qxF "$NETMAC drill" "$STATE/trusted-networks"
  ks guard
  check "  … guard finds the rules intact" ok guard_says '"detail":"intact"'
  # "Another network": the list now trusts only another gateway. The runner's network itself is left alone.
  echo "02:00:00:00:00:99 drill" | sudo tee "$STATE/trusted-networks" >/dev/null
  ks guard
  lan_is closed "on another network, guard closes the LAN"
  check "  … and says why" ok guard_says '"ok":true' '"action":"switched"' 'network changed: LAN off'
  ks guard
  check "  … the next pass finds the switched rules intact (fingerprint saved)" ok guard_says '"detail":"intact"'
  echo "$NETMAC drill" | sudo tee "$STATE/trusted-networks" >/dev/null
  ks guard
  lan_is open "back on the trusted network, guard opens it again"
  check "  … and says why" ok guard_says '"action":"switched"' 'network changed: LAN on (trusted network)'
  sudo pfctl -a com.apple/250.Airtight -F rules >/dev/null 2>&1
  ks guard
  lan_is open "flushed rules come back as the trusted network's rules"
  check "  … still blocking the internet" blocked p tcp "$FIRST" 443
  ks untrust
  lan_is closed "untrust closes the LAN at once"
  echo 'pass out quick all' | sudo tee -a "$STATE/rules-lan.pf" >/dev/null
  ks trust drill
  lan_is closed "a tampered LAN rule set is never loaded"
  check "  … and the internet stays blocked" blocked p tcp "$FIRST" 443
  sudo AIRTIGHT_LANG=en bash "$KS" guard >/dev/null 2>&1
  check "guard will not load it either, and says so" ok guard_says '"ok":false' 'could not be loaded'
  lan_is closed "  … the LAN stays closed"
  check "  … and the internet stays blocked" blocked p tcp "$FIRST" 443
  ks untrust --all
fi
# The policy: what the desktop app sets, so that the helper's fixed "up --config auto" uses it too
ksq() { sudo AIRTIGHT_LANG=en bash "$KS" "$@" >/dev/null 2>&1; }
check "policy refuses an unknown key" ok not ksq policy set lan-everywhere on
check "  … and a value that is not on or off" ok not ksq policy set trusted-lan maybe
check "  … and a host list with odd characters" ok not ksq policy set allow-vpn 'a;b'
check "  … and writes nothing when it refuses" ok test ! -e "$STATE/policy"
ks policy set trusted-lan on
check "policy set writes it root:wheel, mode 644" ok test "$(stat -f '%Su:%Sg %Lp' "$STATE/policy")" = "root:wheel 644"
check "  … and anyone may read it back" ok bash -c "AIRTIGHT_LANG=en bash '$KS' policy | grep -qx trusted-lan=on"
ks up --nodes "$W/nodes.txt" --allow-lan-dns
check "the policy puts a plain up into trusted-LAN mode: both rule sets saved" ok \
  test -s "$STATE/rules-lan.pf" -a -s "$STATE/rules-nolan.pf"
check "  … and the profile says nolan" ok grep -qx nolan "$STATE/profile"
check "  … the saved options hold only the command line (the policy is read again)" ok \
  not sudo grep -q -- --trusted-lan "$STATE/macos.args"
lan_is closed "  … so the LAN is closed on this unmarked network"
check "  … the internet is still blocked" blocked p tcp "$FIRST" 443
if [[ -z $NETMAC ]]; then
  echo "  SKIP  this runner's network cannot be told: trust with no label, refresh and untrust under the policy are not run"
else
  ks trust
  lan_is open "trust with no label (as the helper runs it) opens the LAN"
  check "  … the list names this network, with no label" ok grep -qxF "$NETMAC" "$STATE/trusted-networks"
  ks refresh
  check "refresh keeps the policy's mode" ok bash -c "[[ -s '$STATE/rules-lan.pf' && \$(cat '$STATE/profile') == lan ]]"
  lan_is open "  … and the LAN stays open"
  ks untrust
  lan_is closed "untrust with no MAC (as the helper runs it) closes the LAN"
fi
sudo chmod 666 "$STATE/policy"
ks up --nodes "$W/nodes.txt" --allow-lan-dns
check "a policy that anyone may write is ignored: no trusted-LAN rule sets after up" ok \
  gone "$STATE/rules-lan.pf" "$STATE/rules-nolan.pf" "$STATE/variants.sha256" "$STATE/profile"
check "  … and up says it ignored it" ok grep -qF "Ignoring $STATE/policy" "$W/ks.log"
grep -qF "Ignoring $STATE/policy" "$W/ks.log" || { echo "--- what up printed:"; sed 's/^/    /' "$W/ks.log"; ls -le "$STATE/policy" 2>&1 | sed 's/^/    /'; }
sudo chmod 644 "$STATE/policy"
ks policy reset
check "policy reset removes it" ok test ! -e "$STATE/policy"
# --apply: what the app sends, so that a change asks for the password once and holds at once
ks policy set trusted-lan on --apply
check "policy set --apply with the kill switch on applies it in the same run: trusted-LAN rule sets saved" ok \
  test -s "$STATE/rules-lan.pf"
check "  … and it says so" ok grep -qF "applying it now" "$W/ks.log"
ks policy reset --apply
check "policy reset --apply takes it away in the same run" ok \
  gone "$STATE/rules-lan.pf" "$STATE/rules-nolan.pf" "$STATE/variants.sha256" "$STATE/profile"
ks untrust --all
ks up --nodes "$W/nodes.txt" --allow-lan-dns
check "plain up again: the trusted-LAN rule sets are gone" ok \
  gone "$STATE/rules-lan.pf" "$STATE/rules-nolan.pf" "$STATE/variants.sha256" "$STATE/profile"
lan_is open "  … and the LAN is open as before"
restore_trust
[[ -e $GUARD_PLIST ]] || sudo rm -f "$STATE/guard.json"   # written by the guard passes above

echo "11. Down leaves the network as it was"
ks down
check "no Airtight rules left" ok test -z "$(sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null)"
check "TCP to $FIRST works again" ok p tcp "$FIRST" 443

bound=$(awk -v n="$BLOCKED" 'BEGIN{ if (n>0) printf "%.3f", 300/n; else print 100 }')
echo
echo "blocked attempts: $BLOCKED · leaks: $LEAKS · leak chance per attempt below $bound% (95%, rule of three)"
[[ $FAILED -eq 0 && $LEAKS -eq 0 ]]
