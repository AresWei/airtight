#!/usr/bin/env bash
# End-to-end test of the Linux kill switch with a real mihomo core, a real TUN and real nftables.
#
# Two network namespaces stand in for the world: "client" (this computer: the kill switch,
# mihomo and the apps) and "wan" (the internet: a relay node, a landing node, test sites, the ISP's
# DNS server, a DoT server and STUN servers that log every visitor). A leak is anything that reaches
# them from the client's own address.
# Nothing touches the host's own network. Needs root, iproute2, nftables, python3 and:
#   MIHOMO=/path/to/mihomo  GEODATA=/dir/with/GeoSite.dat,Country.mmdb,geoip.metadb  [CONCORD=/path/to/concord]
#
#   sudo MIHOMO=./mihomo GEODATA=/tmp/geo bash tests/e2e_linux.sh
#   ROUNDS=20 RACE_SECONDS=30 (defaults): how many times the core is killed, how long the Refresh race runs.
# The end line gives the leak bound: 0 leaks in n blocked attempts puts the chance per attempt below 3/n at 95%
# confidence (the rule of three).
set -euo pipefail
cd "$(dirname "$0")/.."

: "${MIHOMO:?set MIHOMO to a mihomo binary}" "${GEODATA:?set GEODATA to a directory with geodata files}"
MIHOMO=$(realpath "$MIHOMO")
# CONCORD=/path/to/concord runs the client on Concord (the core of FlClash 0.9.6+); the relay and landing stay mihomo
CONCORD=${CONCORD:+$(realpath "$CONCORD")}
if [[ -n $CONCORD ]]; then CORE_CMD=("$CONCORD" run); else CORE_CMD=("$MIHOMO"); fi
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

W=$(mktemp -d /tmp/airtight-e2e.XXXXXX)
chmod 755 "$W"
export AIRTIGHT_STATE_DIR="$W/state" AIRTIGHT_LANG=en
CLIENT_IP=198.51.100.2
ROUNDS=${ROUNDS:-20} RACE_SECONDS=${RACE_SECONDS:-30}
[[ $ROUNDS =~ ^[0-9]+$ && $RACE_SECONDS =~ ^[0-9]+$ ]] || { echo "ROUNDS and RACE_SECONDS must be numbers" >&2; exit 2; }
NET="python3 tests/e2e_net.py"
in_c() { ip netns exec at-client "$@"; }
in_w() { ip netns exec at-wan "$@"; }
PIDS=()
CORE_PID=""

cleanup() {
  set +e
  [[ -n $CORE_PID ]] && kill -9 "$CORE_PID" 2>/dev/null
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  # Then everything still running inside the namespaces, so no root process outlives the test
  local n pid
  for n in at-client at-wan; do
    for pid in $(ip netns pids "$n" 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
  done
  sleep 0.3
  ip netns del at-client 2>/dev/null; ip netns del at-wan 2>/dev/null
  rm -rf "$W" /etc/netns/at-client /etc/netns/at-wan; rmdir /etc/netns 2>/dev/null
  # What sections 6 and 7 put on the host, if they stopped halfway
  systemctl disable --now airtight-guard.service >/dev/null 2>&1; rm -f /etc/systemd/system/airtight-guard.service
  rm -f /etc/sudoers.d/airtight; userdel at-e2e-u1 2>/dev/null; userdel at-e2e-u2 2>/dev/null
}
trap cleanup EXIT

# ------------------------------------------------------------------ the world
ip netns add at-client
ip netns add at-wan
# created inside the namespaces, so the host never sees a new network card
ip -n at-client link add at-c0 type veth peer name at-w0 netns at-wan
in_c ip addr add "$CLIENT_IP/24" dev at-c0
in_w ip addr add 198.51.100.1/24 dev at-w0
for n in at-client at-wan; do
  ip netns exec "$n" ip link set lo up
  ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
done
in_c ip link set at-c0 up
in_w ip link set at-w0 up
in_c ip route add default via 198.51.100.1
for a in 10 20 21 30 40 53; do in_w ip addr add "11.0.0.$a/32" dev lo; done
# 11.0.0.53 is "your ISP's DNS", the resolver the system was given (ip netns exec reads these)
for n in at-client at-wan; do mkdir -p "/etc/netns/$n"; echo "nameserver 11.0.0.53" > "/etc/netns/$n/resolv.conf"; done

# Only the landing (running as nobody) may reach 11.0.0.21, so reaching it proves the chain.
# Background jobs start with ip netns exec directly (not a function), so $! is the real process.
in_w nft -f - <<'NFT'
table inet wan {
  chain output {
    type filter hook output priority filter; policy accept;
    ct direction reply accept
    ip daddr 11.0.0.21 tcp dport 80 meta skuid != 65534 reject
  }
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "at-w0" ip daddr 11.0.0.21 reject
  }
}
NFT

WANLOG="$W/wan.log"
ip netns exec at-wan $NET serve "$WANLOG" & PIDS+=($!)

mkdir -p "$W/relay" "$W/landing" "$W/client"
cat > "$W/relay/config.yaml" <<'YAML'
mode: direct
log-level: warning
ipv6: false
listeners:
  - {name: relay, type: socks, listen: 11.0.0.10, port: 1080, udp: true}
YAML
cat > "$W/landing/config.yaml" <<'YAML'
mode: direct
log-level: warning
ipv6: false
listeners:
  - {name: landing, type: socks, listen: 11.0.0.30, port: 1080, udp: false,
     users: [{username: e2e, password: e2e}]}
YAML
chown -R 65534:65534 "$W/landing"
ip netns exec at-wan "$MIHOMO" -d "$W/relay" > "$W/relay.log" 2>&1 & PIDS+=($!)
ip netns exec at-wan setpriv --reuid=65534 --regid=65534 --clear-groups "$MIHOMO" -d "$W/landing" > "$W/landing.log" 2>&1 & PIDS+=($!)

python3 tools/airtight_gen.py tests/fixtures/e2e.toml -o "$W/client/config.yaml" 2>/dev/null
cp "$GEODATA"/GeoSite.dat "$GEODATA"/Country.mmdb "$GEODATA"/geoip.metadb "$W/client/"

start_core() {  # start_core [url]: ready once url opens; "-" when no site can open (the core's log says it is up)
  local url=${1:-http://11.0.0.20/} i
  ip netns exec at-client env HOME="$W/client" "${CORE_CMD[@]}" -d "$W/client" > "$W/core.log" 2>&1 &
  CORE_PID=$!
  for i in $(seq 50); do
    if [[ $url == - ]]; then grep -qE 'TUN.*(interface|listening at)' "$W/core.log" 2>/dev/null && { sleep 1; return 0; }
    else in_c $NET get "$url" >/dev/null 2>&1 && return 0; fi
    sleep 0.2
  done
  echo "--- core log"; cat "$W/core.log"; return 1
}
kill_core() { kill -9 "$CORE_PID"; wait "$CORE_PID" 2>/dev/null || true; CORE_PID=""; sleep 0.5; }
ks() { in_c bash killswitch/linux/airtight.sh "$@" >/dev/null; }

# ------------------------------------------------------------------ checks
FAILED=0; BLOCKED=0; LEAKS=0
check() {  # check "description" expect(ok|blocked) command...
  local desc=$1 want=$2; shift 2
  local got=blocked
  "$@" >/dev/null 2>&1 && got=ok
  if [[ $want == blocked ]]; then if [[ $got == blocked ]]; then BLOCKED=$((BLOCKED+1)); else LEAKS=$((LEAKS+1)); fi; fi
  [[ $want == denied ]] && want=blocked   # "denied": must fail, but it is not a network attempt (not counted)
  if [[ $got == "$want" ]]; then printf '  PASS  %s\n' "$desc"
  else printf '  FAIL  %s (expected %s, got %s)\n' "$desc" "$want" "$got"; FAILED=1; fi
}
count() { if "$@" >/dev/null 2>&1; then LEAKS=$((LEAKS+1)); else BLOCKED=$((BLOCKED+1)); fi; }
no_leak_get() {  # the request fails, or the site saw an address that isn't yours (11.0.0.77 is yours too)
  local out peer; out=$(in_c $NET get "$1") || return 0
  peer=${out#* }; [[ $peer != "$CLIENT_IP" && $peer != 11.0.0.77 ]]
}
peer_is() {  # peer_is URL ip|not:ip  — the site saw this source address
  local out peer; out=$(in_c $NET get "$1") || return 1
  peer=${out#* }
  if [[ $2 == not:* ]]; then [[ $peer != "${2#not:}" ]]; else [[ $peer == "$2" ]]; fi
}
c_get()   { in_c $NET get "$@"; }
c_udp()   { in_c $NET udp "$@"; }
c_conn()  { in_c $NET connect "$@"; }
c_resolve() { in_c $NET resolve "$@"; }
c_dnsq()  { in_c $NET dnsq "$@"; }
stun_is() {  # stun_is HOST ip|not:ip|any  — the STUN server saw this source address
  local seen; seen=$(in_c $NET stun "$1") || return 1
  if [[ $2 == any ]]; then return 0; fi
  if [[ $2 == not:* ]]; then [[ $seen != "${2#not:}" ]]; else [[ $seen == "$2" ]]; fi
}
# Did the DNS / DoT / STUN servers ever see the client's own address (since the log was cleared)?
from_client() { grep -q "^$1 [^ ]* $CLIENT_IP\b" "$WANLOG"; }
none_from_client() { ! from_client "$1"; }
nothing_at() { ! grep -q "^$1 $2 " "$WANLOG"; }   # nothing_at KIND LOCAL-ADDRESS, from anyone
clear_log() { : > "$WANLOG"; }

for i in $(seq 25); do c_conn 11.0.0.10 1080 && c_conn 11.0.0.30 1080 && break; sleep 0.2; done
[[ $i -lt 25 ]] || { echo "test nodes did not start"; cat "$W"/*.log; exit 1; }

echo "1. Without protection the leak paths are open (so the checks below can see a leak)"
check "an app reaches a site directly, from your own address" ok peer_is http://11.0.0.20/ "$CLIENT_IP"
check "UDP reaches a site directly" ok c_udp 11.0.0.20 7
check "a socket bound to the network card gets out" ok c_get http://11.0.0.20/ at-c0
check "a direct connection to the landing gets through" ok c_conn 11.0.0.30 1080 at-c0
check "only the landing can reach the landing-only site" blocked c_get http://11.0.0.21/
check "a lookup goes to your ISP's DNS" ok c_resolve leak.airtight-e2e.com
check "  … and the ISP's DNS sees it from your address" ok from_client dns
check "STUN (what WebRTC uses) sees your own address" ok stun_is 11.0.0.20 "$CLIENT_IP"
selftest() { in_c bash killswitch/linux/airtight.sh selftest "$@"; }
exit_is() { local want=$1; shift; "$@" >/dev/null 2>&1; [[ $? -eq $want ]]; }
check "selftest refuses while the switch is off (an attempt would show your address)" ok exit_is 2 selftest --to 11.0.0.20:80
check "  … made to run anyway, it sees the way out around the TUN is open" ok exit_is 1 env AIRTIGHT_SELFTEST_FORCE=1 ip netns exec at-client bash killswitch/linux/airtight.sh selftest --to 11.0.0.20:80
start_core
kill_core
check "with no kill switch, killing the core sends traffic out from your address" ok peer_is http://11.0.0.20/ "$CLIENT_IP"

echo "2. Kill switch on (before the core, as at boot), then the core starts"
ks up --config "$W/client/config.yaml"
start_core
check "sites go through the relay, not from your address" ok peer_is http://11.0.0.20/ "not:$CLIENT_IP"
check "the landing service goes relay → landing" ok c_get http://11.0.0.21/
check "a DIRECT site opens, made by the core from your address" ok peer_is http://11.0.0.40/ "$CLIENT_IP"
check "UDP goes through the relay" ok c_udp 11.0.0.20 7
check "a socket bound to the network card is blocked" blocked c_get http://11.0.0.20/ at-c0
check "a core-marked socket on the card may go direct" ok c_conn 11.0.0.20 80 at-c0 6666
check "a core-marked socket may not reach the landing directly" blocked c_conn 11.0.0.30 1080 at-c0 6666
check "an app may not reach the landing directly" blocked c_conn 11.0.0.30 1080 at-c0
check "selftest: nothing gets out around the TUN" ok exit_is 0 selftest --to 11.0.0.20:80 --to 11.0.0.40:80
check "  … and it leaves a proxy node alone (let out on purpose)" ok exit_is 2 selftest --to 11.0.0.10:1080
clear_log
check "sites open by name (the name is resolved at the far end)" ok peer_is http://site.airtight-e2e.com/ "not:$CLIENT_IP"
check "a lookup with the system resolver is answered by the core" ok c_resolve lookup.airtight-e2e.com
check "a query sent straight to the ISP's DNS is answered by the core" ok c_dnsq 11.0.0.53 direct.airtight-e2e.com
check "a DNS query bound to the network card is blocked" blocked c_dnsq 11.0.0.53 card.airtight-e2e.com at-c0
c_conn 11.0.0.53 853 >/dev/null 2>&1 || true
check "DoT (port 853) reaches nobody" ok nothing_at dot 11.0.0.53
check "STUN sees the relay, not your address" ok stun_is 11.0.0.20 "not:$CLIENT_IP"
check "UDP for the landing-only service is refused, not sent around the landing" blocked stun_is 11.0.0.21 any
check "  … and the STUN server there never hears it" ok nothing_at stun 11.0.0.21
check "your ISP's DNS never saw a query from your address" ok none_from_client dns
check "no STUN request ever came from your address" ok none_from_client stun

echo "3. The core is killed: nothing gets out"
kill_core
check "TCP to a site" blocked c_get http://11.0.0.20/
check "UDP to a site" blocked c_udp 11.0.0.20 7
check "the DIRECT site" blocked c_get http://11.0.0.40/
check "a socket bound to the network card" blocked c_get http://11.0.0.20/ at-c0
check "a DNS lookup" blocked c_resolve after-kill.airtight-e2e.com
check "STUN (WebRTC)" blocked stun_is 11.0.0.20 any
check "your ISP's DNS never saw a query from your address" ok none_from_client dns
check "no STUN request ever came from your address" ok none_from_client stun

echo "3b. Chaos: the core is killed $ROUNDS times, with the kill switch on all the time"
now() { date +%s.%N; }
: > "$W/recovery.txt"
before=$LEAKS
for _ in $(seq "$ROUNDS"); do
  t0=$(now)
  ip netns exec at-client env HOME="$W/client" "${CORE_CMD[@]}" -d "$W/client" > "$W/core.log" 2>&1 &
  CORE_PID=$!
  ok=0
  for i in $(seq 100); do  # a short timeout, so a try sent before the core is up does not hide the moment it is
    if E2E_TIMEOUT=0.3 in_c $NET get http://11.0.0.20/ >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.05
  done
  [[ $ok -eq 1 ]] && awk -v a="$t0" -v b="$(now)" 'BEGIN{ printf "%.3f\n", b - a }' >> "$W/recovery.txt"
  kill -9 "$CORE_PID"; wait "$CORE_PID" 2>/dev/null || true; CORE_PID=""
  count c_get http://11.0.0.20/
  count c_udp 11.0.0.20 7
  count c_get http://11.0.0.20/ at-c0
done
check "no leak while the core was down ($ROUNDS rounds)" ok test "$LEAKS" -eq "$before"
check "the core came back every time" ok test "$(wc -l < "$W/recovery.txt")" -eq "$ROUNDS"
read -r REC_N REC_MED REC_MAX <<< "$(sort -n "$W/recovery.txt" | awk '{ t[NR] = $1 } END {
  h = int(NR / 2); m = (NR % 2) ? t[h + 1] : (t[h] + t[h + 1]) / 2; print NR, m + 0, t[NR] + 0 }')"
awk -v n="$REC_N" -v m="$REC_MED" -v x="$REC_MAX" 'BEGIN{ printf "  core recovery: n=%d median=%.2fs max=%.2fs\n", n, m, x }'
check "core recovery: median at most 2 s, max at most 5 s" ok awk -v m="$REC_MED" -v x="$REC_MAX" 'BEGIN{ exit !(m <= 2 && x <= 5) }'

echo "3c. Refresh race: connection attempts while the rules are rebuilt over and over (core down)"
( n=0; end=$((SECONDS + RACE_SECONDS))
  while [[ $n -lt 10 || $SECONDS -lt $end ]]; do in_c bash killswitch/linux/airtight.sh refresh >/dev/null 2>&1; n=$((n + 1)); done
  echo "$n" > "$W/refreshes" ) &
RPID=$!
set +e
out=$(in_c python3 tests/e2e_probe.py race "$RACE_SECONDS" 11.0.0.20 80); race_rc=$?
wait $RPID
set -e
echo "    $out · $(cat "$W/refreshes" 2>/dev/null) rebuilds"
a=$(echo "$out" | sed -n 's/.*attempts=\([0-9]*\).*/\1/p'); l=$(echo "$out" | sed -n 's/.*leaks=\([0-9]*\).*/\1/p')
BLOCKED=$((BLOCKED + ${a:-0} - ${l:-0})); LEAKS=$((LEAKS + ${l:-0}))
check "nothing got out while the rules were rebuilt" ok test "$race_rc" -eq 0
check "  … and the race really ran (at least 100 attempts)" ok test "${a:-0}" -ge 100
check "the kill switch is still on after the race" ok bash -c "ip netns exec at-client nft list tables | grep -q airtight"

echo "3d. TunnelVision: a malicious /32 route onto the network card (CVE-2024-3661)"
in_c ip route add 11.0.0.20/32 via 198.51.100.1 dev at-c0
check "TCP via the pushed route blocked (core down)" blocked c_get http://11.0.0.20/
check "UDP via the pushed route blocked" blocked c_udp 11.0.0.20 7
start_core http://11.0.0.40/   # 11.0.0.20 itself is cut off by the pushed route
check "with the core up, the site never sees your address (relayed or blocked)" ok no_leak_get http://11.0.0.20/
kill_core
in_c ip route del 11.0.0.20/32 via 198.51.100.1 dev at-c0

echo "3e. TunnelCrack LocalNet: the network makes the sites' subnet look local"
in_c ip addr add 11.0.0.77/24 dev at-c0
in_w ip route add 11.0.0.77/32 dev at-w0   # replies can come back, so the path is real (checked in 4)
check "the sites' subnet is now on the network card" ok bash -c "! ip netns exec at-client ip route get 11.0.0.20 | grep -q via"
check "TCP to the 'local' site blocked" blocked c_get http://11.0.0.20/
check "UDP to the 'local' site blocked" blocked c_udp 11.0.0.20 7
check "a socket bound to the card blocked" blocked c_get http://11.0.0.20/ at-c0
start_core -   # every site is on the "local" subnet now, so none can open
check "with the core up, the site never sees your address (relayed or blocked)" ok no_leak_get http://11.0.0.20/
kill_core
in_c ip addr del 11.0.0.77/24 dev at-c0
check "the address is gone" ok bash -c "! ip netns exec at-client ip -4 addr show dev at-c0 | grep -q 11.0.0.77"

echo "3f. Guard: someone changes the rules behind the kill switch's back (core down)"
fp_ok() { [[ $(in_c nft -s list table inet airtight 2>/dev/null | sha256sum | awk '{print $1}') == "$(cat "$AIRTIGHT_STATE_DIR/rules.fp")" ]]; }
gstat() { grep -q "\"action\":\"$1\"" "$AIRTIGHT_STATE_DIR/guard.json"; }
rearmed_within() {  # rearmed_within SECONDS: the table is back and matches the saved fingerprint
  local end=$((SECONDS + $1))
  while [[ $SECONDS -le $end ]]; do fp_ok && return 0; sleep 0.1; done
  return 1
}
ks guard
check "one guard pass: the rules are intact, nothing changed" ok bash -c "grep -q '\"detail\":\"intact\"' '$AIRTIGHT_STATE_DIR/guard.json'"
check "the guard status is world-readable" ok bash -c "[[ \$(stat -c %a '$AIRTIGHT_STATE_DIR/guard.json') == 644 ]]"
in_c nft insert rule inet airtight output accept
check "a rule that accepts everything was slipped in" ok bash -c "ip netns exec at-client nft list chain inet airtight output | head -4 | grep -q 'accept\$'"
ks guard
check "one guard pass re-arms from the saved rules" ok gstat rearmed
check "  … the rules match the saved fingerprint again" ok fp_ok
check "  … and TCP is blocked again" blocked c_get http://11.0.0.20/
in_c nft add table inet at-evil
in_c nft add chain inet at-evil o '{ type filter hook output priority -10; policy accept; }'
in_c nft add rule inet at-evil o accept
check "another table that accepts everything first does not open the way" blocked c_get http://11.0.0.20/
in_c nft delete table inet at-evil

ip netns exec at-client env AIRTIGHT_GUARD_TICK=1 AIRTIGHT_GUARD_SELFTEST_TO=11.0.0.20:80 bash killswitch/linux/airtight.sh guard --loop > "$W/guard.log" 2>&1 &
GUARD_PID=$!; PIDS+=("$GUARD_PID")
sleep 1.5
t0=$SECONDS
in_c nft delete table inet airtight
check "guard --loop puts a deleted table back within 3 s" ok rearmed_within 3
echo "    re-armed after about $((SECONDS - t0)) s"
check "  … and TCP is blocked" blocked c_get http://11.0.0.20/
in_c nft flush chain inet airtight output
in_c nft add rule inet airtight output accept
check "guard --loop undoes an emptied chain within 3 s" ok rearmed_within 3
check "  … and UDP is blocked" blocked c_udp 11.0.0.20 7
# auto_test WHY: the guard's own leak test after WHY has run and found nothing getting out
auto_test() { local i; for i in $(seq 120); do grep -q "\"why\":\"$1\",\"blocked\":[1-9][0-9]*,\"out\":0}" "$AIRTIGHT_STATE_DIR/selftest.json" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
check "after a re-arm the guard runs a leak test by itself: nothing gets out" ok auto_test rearm
check "  … its result is world-readable (the app shows it)" ok bash -c "[[ \$(stat -c %a '$AIRTIGHT_STATE_DIR/selftest.json') == 644 ]]"
sleep 8; rm -f "$AIRTIGHT_STATE_DIR/selftest.json"   # let a second test (from the emptied chain) finish first
t0=$SECONDS
in_c ip addr add 192.0.2.99/32 dev at-c0
check "after a network change the guard runs a leak test by itself: nothing gets out" ok auto_test network
echo "    tested about $((SECONDS - t0)) s after the change"
check "  … status shows it" ok bash -c "ip netns exec at-client bash killswitch/linux/airtight.sh status 2>&1 | grep -q 'Last automatic leak test'"
# The other side: a way out the guard has nothing to put back, so only a test can see it. Another table gives
# the web site's packets the core's own mark, which the kill switch lets out (the airtight table stays as it was).
in_c nft add table inet at-leak
in_c nft add chain inet at-leak o '{ type filter hook output priority -150; policy accept; }'
in_c nft add rule inet at-leak o ip daddr 11.0.0.20 tcp dport 80 meta mark set 6666
check "a program that borrows the core's mark gets out around the switch (the leak to find)" ok c_get http://11.0.0.20/
sleep 6; rm -f "$AIRTIGHT_STATE_DIR/selftest.json"
in_c ip addr add 192.0.2.98/32 dev at-c0
auto_leak() { local i; for i in $(seq 120); do grep -q '"why":"network","blocked":[0-9]*,"out":[1-9]' "$AIRTIGHT_STATE_DIR/selftest.json" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
check "the guard's own test after the next network change reports it (out > 0)" ok auto_leak
check "  … and the guard log warns about it" ok bash -c "grep -q 'way(s) out around the TUN' '$W/guard.log'"
in_c nft delete table inet at-leak
in_c ip addr del 192.0.2.98/32 dev at-c0
check "with that table gone, the next test finds nothing getting out again" ok auto_test network
in_c ip addr del 192.0.2.99/32 dev at-c0
sleep 6
ks down
sleep 3
check "guard leaves it off after down (it never turns protection on)" denied in_c nft list table inet airtight
check "  … down clears the last leak test result (it says nothing about the next time)" ok bash -c "[[ ! -e '$AIRTIGHT_STATE_DIR/selftest.json' ]]"
check "  … and the network is back" ok peer_is http://11.0.0.20/ "$CLIENT_IP"
ks up --config "$W/client/config.yaml"
# kill -9 the whole pause (ip, bash and the sleep it waits in), so it can never put the rules back itself:
# only the guard can.
ip netns exec at-client bash killswitch/linux/airtight.sh pause 2 > /dev/null 2>&1 &
PAUSE_PID=$!
sleep 0.7
check "pause takes the rules down" denied in_c nft list table inet airtight
kill_tree() { local p k; for p in "$@"; do k=$(pgrep -P "$p" | tr '\n' ' ' || true); kill -9 "$p" 2>/dev/null || true; [[ -z $k ]] || kill_tree $k; done; }
mapfile -t PAUSE_PIDS < <(pgrep -f '[a]irtight.sh pause 2')
kill_tree "$PAUSE_PID" "${PAUSE_PIDS[@]}"; wait "$PAUSE_PID" 2>/dev/null || true
check "  … the pause is gone without cleaning up" ok bash -c "! pgrep -f '[a]irtight.sh pause 2' >/dev/null && [[ -e '$AIRTIGHT_STATE_DIR/paused' ]]"
check "a pause that is killed still ends: guard re-arms when its time runs out" ok rearmed_within 5
# guard writes its status just after the rules are back, and its next pass may already say "intact":
# its log keeps every pass, so wait for the line there
check "  … guard says why" ok bash -c "for i in \$(seq 30); do grep -q 'pause ran out' '$W/guard.log' && exit 0; sleep 0.1; done; exit 1"
check "  … and TCP is blocked" blocked c_get http://11.0.0.20/
kill "$GUARD_PID" 2>/dev/null || true; wait "$GUARD_PID" 2>/dev/null || true

echo "3g. Only the core's own TUN; another VPN alongside; the LAN only on trusted networks"
# A stray card named like a TUN (tun9) with a route to the DIRECT site through it
ip -n at-client link add tun9 type veth peer name at-t9 netns at-wan
in_c ip addr add 10.9.0.2/30 dev tun9; in_w ip addr add 10.9.0.1/30 dev at-t9
in_c ip link set tun9 up; in_w ip link set at-t9 up
in_c ip route add 11.0.0.40/32 via 10.9.0.1 dev tun9
check "up pinned the rules to the core's own TUN (the config names it Meta)" ok \
  bash -c "[[ \$(cat '$AIRTIGHT_STATE_DIR/tun.names') == 'Meta' ]]"
check "a stray tun* card is not let out" blocked c_get http://11.0.0.40/
ks up --config "$W/client/config.yaml" --any-tun
check "--any-tun lets any tun* card out (the old behaviour)" ok peer_is http://11.0.0.40/ 10.9.0.2
ks up --config "$W/client/config.yaml" --tun tun9
check "--tun NAME lets that one card out too" ok peer_is http://11.0.0.40/ 10.9.0.2
check "  … and the network card itself is still blocked" blocked c_get http://11.0.0.20/
in_c ip route del 11.0.0.40/32; in_c ip link del tun9

# Another VPN: a UDP tunnel (VXLAN, port 4789) to its server 11.0.0.60, carrying 11.0.0.70
for a in 60 70; do in_w ip addr add "11.0.0.$a/32" dev lo; done
in_c ip link add at-vpn type vxlan id 42 local "$CLIENT_IP" remote 11.0.0.60 dstport 4789
in_w ip link add at-vpns type vxlan id 42 local 11.0.0.60 remote "$CLIENT_IP" dstport 4789
in_c ip addr add 10.8.0.2/30 dev at-vpn; in_w ip addr add 10.8.0.1/30 dev at-vpns
in_c ip link set at-vpn up; in_w ip link set at-vpns up
in_c ip route add 11.0.0.70/32 dev at-vpn
ks up --config "$W/client/config.yaml" --tun at-vpn
check "the other VPN's own card alone is not enough: its server is not let through" blocked c_get http://11.0.0.70/
ks up --config "$W/client/config.yaml" --tun at-vpn --allow-vpn 11.0.0.60
check "--allow-vpn lets the other VPN reach its server, and its traffic flows" ok peer_is http://11.0.0.70/ 10.8.0.2
check "  … other direct traffic is still blocked" blocked c_get http://11.0.0.20/
check "  … and UDP too" blocked c_udp 11.0.0.20 7
in_c ip route del 11.0.0.70/32; in_c ip link del at-vpn; in_w ip link del at-vpns

# Trusted networks: a LAN host, and the network told by the gateway's MAC address
GWMAC=$(in_w cat /sys/class/net/at-w0/address)
in_c ip neigh replace 198.51.100.1 lladdr "$GWMAC" dev at-c0 nud permanent
in_w ip addr add 192.168.77.1/24 dev at-w0; in_c ip addr add 192.168.77.2/24 dev at-c0
ks up --config "$W/client/config.yaml" --trusted-lan
check "--trusted-lan: on a network nobody marked, the LAN is closed" blocked c_get http://192.168.77.1/
ks trust home
check "trust opens the LAN at once" ok c_get http://192.168.77.1/
check "  … the internet still only through the proxy" blocked c_get http://11.0.0.20/
check "  … the list names this network" ok bash -c "grep -q '^$GWMAC home\$' '$AIRTIGHT_STATE_DIR/trusted-networks'"
in_c ip neigh replace 198.51.100.1 lladdr 02:00:00:00:00:99 dev at-c0 nud permanent
ks guard
check "on another network, guard closes the LAN" blocked c_get http://192.168.77.1/
check "  … and says why" ok bash -c "grep -q 'network changed: LAN off' '$AIRTIGHT_STATE_DIR/guard.json'"
check "  … the rules match the saved fingerprint" ok fp_ok
in_c ip neigh replace 198.51.100.1 lladdr "$GWMAC" dev at-c0 nud permanent
ks guard
check "back on the trusted network, guard opens it again" ok c_get http://192.168.77.1/
in_c nft delete table inet airtight
ks guard
check "a deleted table comes back as the trusted network's rules" ok c_get http://192.168.77.1/
check "  … still blocking the internet" blocked c_get http://11.0.0.20/
ks untrust
check "untrust closes the LAN at once" blocked c_get http://192.168.77.1/
echo '    ip daddr 0.0.0.0/0 accept' >> "$AIRTIGHT_STATE_DIR/rules-lan.nft"
ks trust home || true
check "a tampered rule set is never loaded" blocked c_get http://192.168.77.1/
check "  … and the internet stays blocked" blocked c_get http://11.0.0.20/
ks untrust --all
# The policy: what the desktop app sets, so that the helper's fixed "up --config auto" uses it too
check "policy refuses an unknown key" denied ks policy set lan-everywhere on
check "  … and a value that is not on or off" denied ks policy set trusted-lan maybe
check "  … and a host list with odd characters" denied ks policy set allow-vpn 'a;b'
ks policy set trusted-lan on
ks up --config "$W/client/config.yaml"
check "the policy puts a plain up into trusted-LAN mode: the LAN is closed here" blocked c_get http://192.168.77.1/
ks trust
check "trust with no label (as the helper runs it) opens the LAN" ok c_get http://192.168.77.1/
ks refresh
check "refresh keeps the policy's mode" ok bash -c "[[ -s '$AIRTIGHT_STATE_DIR/rules-lan.nft' && \$(cat '$AIRTIGHT_STATE_DIR/profile') == lan ]]"
ks untrust
chmod 666 "$AIRTIGHT_STATE_DIR/policy"
ks up --config "$W/client/config.yaml"
check "a policy that anyone may write is ignored" denied test -e "$AIRTIGHT_STATE_DIR/rules-lan.nft"
chmod 644 "$AIRTIGHT_STATE_DIR/policy"
ks policy reset
check "policy reset removes it" denied test -e "$AIRTIGHT_STATE_DIR/policy"
# --apply: what the app sends, so that a change asks for the password once and holds at once
check "policy set --apply with the kill switch on applies it in the same run" ok ks policy set trusted-lan on --apply
check "  … the trusted-LAN rule sets are there at once" ok test -s "$AIRTIGHT_STATE_DIR/rules-lan.nft"
check "policy reset --apply takes it away in the same run" ok ks policy reset --apply
check "  … the trusted-LAN rule sets are gone at once" denied test -e "$AIRTIGHT_STATE_DIR/rules-lan.nft"
ks untrust --all
in_c ip addr del 192.168.77.2/24 dev at-c0; in_w ip addr del 192.168.77.1/24 dev at-w0
ks up --config "$W/client/config.yaml"
check "plain up again: the trusted-LAN rule sets are gone" denied test -e "$AIRTIGHT_STATE_DIR/rules-lan.nft"

check "the on/off marker for the desktop app says on" ok test -s "$AIRTIGHT_STATE_DIR/active"
echo "4. Kill switch off: the network is back"
ks down
check "  … and the marker is gone" blocked test -e "$AIRTIGHT_STATE_DIR/active"
check "with it off, policy set --apply only saves the policy" ok ks policy set trusted-lan on --apply
check "  … and does not turn the kill switch on" denied test -e "$AIRTIGHT_STATE_DIR/active"
ks policy reset
check "sites open again" ok peer_is http://11.0.0.20/ "$CLIENT_IP"
in_c ip addr add 11.0.0.77/24 dev at-c0
check "without the kill switch the LocalNet path really goes out (so 3e tested something)" ok peer_is http://11.0.0.20/ 11.0.0.77
in_c ip addr del 11.0.0.77/24 dev at-c0

echo "5. --no-core-direct: the core may only use the proxy"
ks up --config "$W/client/config.yaml" --no-core-direct
start_core
check "sites still go through the relay" ok peer_is http://11.0.0.20/ "not:$CLIENT_IP"
check "the DIRECT site is blocked" blocked c_get http://11.0.0.40/
kill_core
ks down

echo "6. guard-install: a systemd service runs guard --loop (protection off here, so it must leave everything alone)"
host() { env -u AIRTIGHT_STATE_DIR bash killswitch/linux/airtight.sh "$@" >/dev/null; }
HOST_STATE_EXISTED=no; [[ -e /etc/airtight ]] && HOST_STATE_EXISTED=yes
if [[ -d /run/systemd/system ]]; then
  host guard-install
  check "the guard service is running" ok systemctl is-active -q airtight-guard
  for i in $(seq 30); do grep -q '"action":"none"' /etc/airtight/guard.json 2>/dev/null && break; sleep 0.2; done
  check "  … it reports off and does nothing" ok grep -q '"detail":"off"' /etc/airtight/guard.json
  check "  … no rules appeared" denied nft list table inet airtight
  check "  … it runs the installed copy, byte for byte this script" ok cmp -s /usr/local/sbin/airtight killswitch/linux/airtight.sh
  host guard-uninstall
  check "guard-uninstall stops and removes the service" denied test -e /etc/systemd/system/airtight-guard.service
  check "  … and the installed copy" denied test -e /usr/local/sbin/airtight
else
  echo "  SKIP  no systemd here"
fi

echo "7. Helper (off by default): one user may run exactly the allowed commands, nothing else"
useradd -M -s /bin/bash at-e2e-u1; useradd -M -s /bin/bash at-e2e-u2
as1() { runuser -u at-e2e-u1 -- "$@"; }
check "before helper-install, the user can't run anything as root" denied as1 sudo -n /usr/local/sbin/airtight status
host helper-install --user at-e2e-u1
check "sudo's configuration checks out with the helper in it" ok visudo -c
check "the sudoers file is root-owned and 440" ok bash -c "[[ \$(stat -c '%U %a' /etc/sudoers.d/airtight) == 'root 440' ]]"
check "the user runs status without a password" ok as1 sudo -n /usr/local/sbin/airtight status
check "the user runs guard without a password" ok as1 sudo -n /usr/local/sbin/airtight guard
check "the user may mark or unmark the current network (trust, untrust)" ok bash -c "runuser -u at-e2e-u1 -- sudo -n -l /usr/local/sbin/airtight trust >/dev/null && runuser -u at-e2e-u1 -- sudo -n -l /usr/local/sbin/airtight untrust >/dev/null"
check "  … but not trust with a label or untrust --all" denied bash -c "runuser -u at-e2e-u1 -- sudo -n -l /usr/local/sbin/airtight trust x >/dev/null || runuser -u at-e2e-u1 -- sudo -n -l /usr/local/sbin/airtight untrust --all >/dev/null"
check "  … nor change the policy" denied as1 sudo -n -l /usr/local/sbin/airtight policy set trusted-lan off
check "  … but can't add arguments" denied as1 sudo -n /usr/local/sbin/airtight up --config /etc/shadow
check "  … can't run another command of the script" denied as1 sudo -n /usr/local/sbin/airtight install
check "  … can't run a shell" denied as1 sudo -n /bin/sh -c id
check "  … can't run another copy of the script" denied as1 sudo -n /bin/bash "$PWD/killswitch/linux/airtight.sh" status
check "  … and can't change the installed copy" denied as1 sh -c 'echo x >> /usr/local/sbin/airtight'
check "another user gets nothing" denied runuser -u at-e2e-u2 -- sudo -n /usr/local/sbin/airtight status
check "a user name that is a sudoers keyword is refused" denied host helper-install --user ALL
check "  … and so is a group" denied host helper-install --user %sudo
check "  … and root" denied host helper-install --user root
host helper-uninstall
check "helper-uninstall removes the sudoers file" denied test -e /etc/sudoers.d/airtight
check "  … and the installed copy" denied test -e /usr/local/sbin/airtight
check "  … and the user can't run status any more" denied as1 sudo -n /usr/local/sbin/airtight status
userdel at-e2e-u1; userdel at-e2e-u2
[[ $HOST_STATE_EXISTED == yes ]] || rm -rf /etc/airtight

if [[ $FAILED -ne 0 ]]; then
  echo "--- core log"; tail -n 40 "$W/core.log"
  echo "--- kill switch"; in_c nft list ruleset 2>/dev/null | head -60
  exit 1
fi
bound=$(awk -v n="$BLOCKED" 'BEGIN{ if (n>0) printf "%.3f", 300/n; else print 100 }')
echo "blocked attempts: $BLOCKED · leaks: $LEAKS · leak chance per attempt below $bound% (95%, rule of three)"
[[ $LEAKS -eq 0 ]] || exit 1
echo "all end-to-end checks passed"
