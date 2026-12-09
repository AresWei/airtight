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
# At the end it prints the leak bound: with n blocked attempts and 0 leaks, the chance of a leak per
# attempt is below 3/n at 95% confidence (the rule of three).
#
# A hosted CI runner talks to GitHub the whole time, so its open connections and DNS servers go in the
# nodes file. The protected window is kept short and down always runs. Runs as a normal user with sudo.
#
#   MIHOMO=/path/to/mihomo bash tests/e2e_macos.sh [--rounds 20] [--race-seconds 30]
#   (the older forms still work: a bare ROUNDS argument, and RACE_SECONDS in the environment)
set -u
cd "$(dirname "$0")/.." || exit 1
: "${MIHOMO:?set MIHOMO to a mihomo binary}"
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

cp "$MIHOMO" "$W/mihomo"; chmod 755 "$W/mihomo"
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
  CORE_PID=$(sudo sh -c "'$W/mihomo' -d '$W' > '$W/core.log' 2>&1 & echo \$!")
  for _ in $(seq 60); do via_core https://1.0.0.1/ && return 0; sleep 0.25; done
  cat "$W/core.log"; echo "the core did not start"; exit 1
}
stop_core() { [[ -n $CORE_PID ]] && sudo kill -9 "$CORE_PID" 2>/dev/null; CORE_PID=""; sleep 0.3; }
# Start the core again and set RECOVERY to the seconds until the first request through it reaches the DIRECT site
restart_core_timed() {
  local t0 t1
  t0=$(now)
  CORE_PID=$(sudo sh -c "'$W/mihomo' -d '$W' > '$W/core.log' 2>&1 & echo \$!")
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
cleanup() {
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
{ $PROBE established; scutil --dns | awk '/nameserver\[[0-9]+\]/{print $3}' | grep -E '^[0-9.]+$'; } |
  sort -u | grep -vxF -e 1.1.1.1 -e 8.8.8.8 -e "$EVIL" -e "${STUN_HOST:-none}" > "$W/keep.txt"
{ cat "$W/keep.txt"; echo $NODE; } > "$W/nodes.txt"
echo "nodes file: the test node and $(grep -c . "$W/keep.txt") runner address(es); gateway $GW"

start_core
ks up --nodes "$W/nodes.txt" --allow-lan-dns
sleep 1

echo "1. Apps cannot leave around the TUN"
for s in $TCP_SITES; do check "TCP to $s blocked" blocked p tcp "$s" 443; done
for s in $DNS_SITES; do check "UDP DNS to $s blocked" blocked p dns "$s"; done
[[ $STUN_OK == yes ]] && check "STUN (WebRTC) blocked" blocked p stun "$STUN_HOST" 19302
check "DoT to 8.8.8.8:853 blocked" blocked p tcp 8.8.8.8 853
check "the node is reachable" ok p tcp $NODE 443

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
# at least 10 reloads, and more until the race is over (a long nightly race keeps reloading)
( n=0; end=$((SECONDS + RACE_SECONDS))
  while [[ $n -lt 10 || $SECONDS -lt $end ]]; do sudo AIRTIGHT_LANG=en bash "$KS" refresh >/dev/null 2>&1; n=$((n + 1)); done ) &
RPID=$!
out=$($PROBE race "$RACE_SECONDS" "$FIRST" 443); race_rc=$?
wait $RPID
echo "    $out"
a=$(echo "$out" | sed -n 's/.*attempts=\([0-9]*\).*/\1/p'); l=$(echo "$out" | sed -n 's/.*leaks=\([0-9]*\).*/\1/p')
BLOCKED=$((BLOCKED + ${a:-0} - ${l:-0})); LEAKS=$((LEAKS + ${l:-0}))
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

echo "8. Down leaves the network as it was"
ks down
check "no Airtight rules left" ok test -z "$(sudo pfctl -a com.apple/250.Airtight -sr 2>/dev/null)"
check "TCP to $FIRST works again" ok p tcp "$FIRST" 443

bound=$(awk -v n="$BLOCKED" 'BEGIN{ if (n>0) printf "%.3f", 300/n; else print 100 }')
echo
echo "blocked attempts: $BLOCKED · leaks: $LEAKS · leak chance per attempt below $bound% (95%, rule of three)"
[[ $FAILED -eq 0 && $LEAKS -eq 0 ]]
