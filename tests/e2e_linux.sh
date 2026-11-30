#!/usr/bin/env bash
# End-to-end test of the Linux kill switch with a real mihomo core, a real TUN and real nftables.
#
# Two network namespaces stand in for the world: "client" (this computer: the kill switch,
# mihomo and the apps) and "wan" (the internet: a relay node, a landing node and test sites).
# Nothing touches the host's own network. Needs root, iproute2, nftables, python3 and:
#   MIHOMO=/path/to/mihomo  GEODATA=/dir/with/GeoSite.dat,Country.mmdb,geoip.metadb
#
#   sudo MIHOMO=./mihomo GEODATA=/tmp/geo bash tests/e2e_linux.sh
set -euo pipefail
cd "$(dirname "$0")/.."

: "${MIHOMO:?set MIHOMO to a mihomo binary}" "${GEODATA:?set GEODATA to a directory with geodata files}"
MIHOMO=$(realpath "$MIHOMO")
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

W=$(mktemp -d /tmp/airtight-e2e.XXXXXX)
chmod 755 "$W"
export AIRTIGHT_STATE_DIR="$W/state" AIRTIGHT_LANG=en
CLIENT_IP=198.51.100.2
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
  rm -rf "$W"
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
for a in 10 20 21 30 40; do in_w ip addr add "11.0.0.$a/32" dev lo; done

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

ip netns exec at-wan $NET serve & PIDS+=($!)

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

start_core() {
  ip netns exec at-client "$MIHOMO" -d "$W/client" > "$W/core.log" 2>&1 &
  CORE_PID=$!
  local i
  for i in $(seq 50); do
    in_c $NET get http://11.0.0.20/ >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  echo "--- core log"; cat "$W/core.log"; return 1
}
kill_core() { kill -9 "$CORE_PID"; wait "$CORE_PID" 2>/dev/null || true; CORE_PID=""; sleep 0.5; }
ks() { in_c bash killswitch/linux/airtight.sh "$@" >/dev/null; }

# ------------------------------------------------------------------ checks
FAILED=0
check() {  # check "description" expect(ok|blocked) command...
  local desc=$1 want=$2; shift 2
  local got=blocked
  "$@" >/dev/null 2>&1 && got=ok
  if [[ $got == "$want" ]]; then printf '  PASS  %s\n' "$desc"
  else printf '  FAIL  %s (expected %s, got %s)\n' "$desc" "$want" "$got"; FAILED=1; fi
}
peer_is() {  # peer_is URL ip|not:ip  — the site saw this source address
  local out peer; out=$(in_c $NET get "$1") || return 1
  peer=${out#* }
  if [[ $2 == not:* ]]; then [[ $peer != "${2#not:}" ]]; else [[ $peer == "$2" ]]; fi
}
c_get()   { in_c $NET get "$@"; }
c_udp()   { in_c $NET udp "$@"; }
c_conn()  { in_c $NET connect "$@"; }

for i in $(seq 25); do c_conn 11.0.0.10 1080 && c_conn 11.0.0.30 1080 && break; sleep 0.2; done
[[ $i -lt 25 ]] || { echo "test nodes did not start"; cat "$W"/*.log; exit 1; }

echo "1. Without protection the leak paths are open (so the checks below can see a leak)"
check "an app reaches a site directly, from your own address" ok peer_is http://11.0.0.20/ "$CLIENT_IP"
check "UDP reaches a site directly" ok c_udp 11.0.0.20 7
check "a socket bound to the network card gets out" ok c_get http://11.0.0.20/ at-c0
check "a direct connection to the landing gets through" ok c_conn 11.0.0.30 1080 at-c0
check "only the landing can reach the landing-only site" blocked c_get http://11.0.0.21/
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

echo "3. The core is killed: nothing gets out"
kill_core
check "TCP to a site" blocked c_get http://11.0.0.20/
check "UDP to a site" blocked c_udp 11.0.0.20 7
check "the DIRECT site" blocked c_get http://11.0.0.40/
check "a socket bound to the network card" blocked c_get http://11.0.0.20/ at-c0

echo "4. Kill switch off: the network is back"
ks down
check "sites open again" ok peer_is http://11.0.0.20/ "$CLIENT_IP"

echo "5. --no-core-direct: the core may only use the proxy"
ks up --config "$W/client/config.yaml" --no-core-direct
start_core
check "sites still go through the relay" ok peer_is http://11.0.0.20/ "not:$CLIENT_IP"
check "the DIRECT site is blocked" blocked c_get http://11.0.0.40/
kill_core
ks down

if [[ $FAILED -ne 0 ]]; then
  echo "--- core log"; tail -n 40 "$W/core.log"
  echo "--- kill switch"; in_c nft list ruleset 2>/dev/null | head -60
  exit 1
fi
echo "all end-to-end checks passed"
