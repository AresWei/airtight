#!/usr/bin/env bash
# Regression tests for kill switch node parsing: first hops allowed, landings excluded, overlaps treated as landings
set -euo pipefail
cd "$(dirname "$0")/.."
expected=$'198.51.100.21\n198.51.100.22'
for os in ${TEST_OS:-linux macos}; do
  got=$("${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" nodes \
        --config tests/fixtures/subscription.yaml --config config/topologies/double-chain.yaml 2>/dev/null)
  if [[ $got != "$expected" ]]; then
    echo "FAIL [$os]: got <$got>"; exit 1
  fi
  echo "PASS [$os]"
done

# Messages: English by default, Chinese with AIRTIGHT_LANG=zh or a zh_* locale
for os in ${TEST_OS:-linux macos}; do
  en=$(LC_ALL='' LC_MESSAGES='' LANG=C.UTF-8 "${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" 2>&1 || true)
  zh=$(AIRTIGHT_LANG=zh "${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" 2>&1 || true)
  zl=$(LC_ALL='' LC_MESSAGES='' LANG=zh_CN.UTF-8 "${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" 2>&1 || true)
  err=$(LC_ALL='' LC_MESSAGES='' LANG=C.UTF-8 "${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" render --config 2>&1 || true)
  if [[ $en != *"Usage:"* || $zh != *"用法："* || $zl != *"用法："* || $err != *"--config needs a value"* ]]; then
    echo "FAIL [$os]: language selection"; exit 1
  fi
  echo "PASS [$os] messages"
done

# Bootstrap DNS comes from the config when it names any, else the built-in list
for os in ${TEST_OS:-linux macos}; do
  ov=$("${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" boot-dns --config config/topologies/overseas.yaml 2>/dev/null | tr '\n' ' ')
  cn=$("${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" boot-dns --config config/topologies/chain.yaml 2>/dev/null | tr '\n' ' ')
  no=$("${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" boot-dns --config tests/fixtures/subscription.yaml 2>/dev/null | tr '\n' ' ')
  if [[ $ov != "1.0.0.1 9.9.9.9 " || $cn != "1.12.12.12 119.29.29.29 223.5.5.5 " || $no != "223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29 " ]]; then
    echo "FAIL [$os]: bootstrap <$ov> <$cn> <$no>"; exit 1
  fi
  echo "PASS [$os] bootstrap"
done

# Landing addresses are found so the kill switch can block direct connections to them
for os in ${TEST_OS:-linux macos}; do
  got=$("${BASH_BIN:-bash}" "killswitch/$os/airtight.sh" landings --config config/topologies/double-chain.yaml 2>/dev/null | tr '\n' ' ')
  [[ $got == "203.0.113.50 203.0.113.90 " ]] || { echo "FAIL [$os]: landings <$got>"; exit 1; }
  echo "PASS [$os] landings"
done

# sing-box configs (JSON): first hops, landings (a detour through another proxy) and bootstrap DNS, read
# without jq or python. The edge config hides a "server" in a password, detours one node through a direct
# outbound (still a first hop), and has a WireGuard endpoint and a legacy DNS server.
for os in ${TEST_OS:-linux macos}; do
  K="killswitch/$os/airtight.sh"
  f=$("${BASH_BIN:-bash}" "$K" nodes --config tests/fixtures/sing-box-double-chain.json 2>/dev/null | tr '\n' ' ')
  l=$("${BASH_BIN:-bash}" "$K" landings --config tests/fixtures/sing-box-double-chain.json 2>/dev/null | tr '\n' ' ')
  b=$("${BASH_BIN:-bash}" "$K" boot-dns --config tests/fixtures/sing-box-double-chain.json 2>/dev/null | tr '\n' ' ')
  want_f="192.0.2.11 192.0.2.21 198.51.100.31 198.51.100.32 198.51.100.41 198.51.100.42 203.0.113.51 203.0.113.61 203.0.113.71 203.0.113.81 203.0.113.91 "
  if [[ $f != *"$want_f"* || $f == *203.0.113.50* || $f == *203.0.113.90* || $l != "203.0.113.50 203.0.113.90 " || $b != "223.5.5.5 " ]]; then
    echo "FAIL [$os]: sing-box nodes <$f> landings <$l> boot <$b>"; exit 1
  fi
  e=$(LC_ALL=C "${BASH_BIN:-bash}" "$K" nodes --config tests/fixtures/sing-box-edge.json 2>/dev/null | tr '\n' ' ')
  el=$("${BASH_BIN:-bash}" "$K" landings --config tests/fixtures/sing-box-edge.json 2>/dev/null | tr '\n' ' ')
  eb=$("${BASH_BIN:-bash}" "$K" boot-dns --config tests/fixtures/sing-box-edge.json 2>/dev/null | tr '\n' ' ')
  if [[ $e == *6.6.6.6* || $e != *198.51.100.1\ * || $e != *198.51.100.77* || $e == *203.0.113.9* || $el != "203.0.113.9 " || $eb != "192.0.2.53 9.9.9.9 " ]]; then
    echo "FAIL [$os]: sing-box edge nodes <$e> landings <$el> boot <$eb>"; exit 1
  fi
  # what sing-box takes and a careless reader gets wrong: comments with words in them, keys in another case or
  # \u-escaped, null; and what it refuses, which must stop the reading rather than be half read
  tf=$("${BASH_BIN:-bash}" "$K" nodes --config tests/fixtures/sing-box-tricky.json 2>/dev/null | tr '\n' ' ')
  tl=$("${BASH_BIN:-bash}" "$K" landings --config tests/fixtures/sing-box-tricky.json 2>/dev/null | tr '\n' ' ')
  bad=$(mktemp); printf '{"outbounds": [{"type": "socks", "tag": "a", "server": "192.0.2.5"} {"type": "socks"}]}' > "$bad"
  dup=$(mktemp); printf '{"outbounds": [{"type": "selector", "tag": "p\\bq", "outbounds": ["n"]}, {"type": "socks", "tag": "L", "server": "203.0.113.9", "detour": "p\\bq"}, {"type": "direct", "tag": "pbq"}]}' > "$dup"
  if [[ $tf != "198.51.100.1 198.51.100.2 " || $tl != "203.0.113.10 203.0.113.11 203.0.113.9 " ]] ||
     "${BASH_BIN:-bash}" "$K" nodes --config "$bad" >/dev/null 2>&1 || "${BASH_BIN:-bash}" "$K" nodes --config "$dup" >/dev/null 2>&1; then
    rm -f "$dup"
    rm -f "$bad"; echo "FAIL [$os]: sing-box tricky <$tf> <$tl> or a broken config was read"; exit 1
  fi
  rm -f "$bad" "$dup"
  # a big subscription reads in about linear time (macOS awk took minutes for 300 nodes when each character was a substr)
  big=$(mktemp)
  { printf '{"outbounds": ['; for ((k = 1; k <= 400; k++)); do
      printf '{"type": "vmess", "tag": "node %d", "server": "198.51.%d.%d", "server_port": 443, "uuid": "1b2a3c4d-0000-4000-8000-000000000001", "transport": {"type": "ws", "path": "/a-long-path-%d", "headers": {"Host": "cdn.example.com"}}, "tls": {"enabled": true, "server_name": "cdn.example.com"}},' "$k" $((k / 200)) $((k % 200)) "$k"
    done; printf '{"type": "direct", "tag": "direct"}]}'; } > "$big"
  t0=$SECONDS; n=$("${BASH_BIN:-bash}" "$K" nodes --config "$big" 2>/dev/null | wc -l | tr -d ' '); rm -f "$big"
  [[ $n == 400 && $((SECONDS - t0)) -lt 10 ]] || { echo "FAIL [$os]: a 400-node sing-box config gave $n nodes in $((SECONDS - t0)) s"; exit 1; }
  # the TUN to pin: its interface_name, else the card holding its address (the default tun* when none is up)
  if [[ $os == linux ]]; then
    t=$("${BASH_BIN:-bash}" "$K" core-tun --config tests/fixtures/sing-box-double-chain.json 2>/dev/null | tr '\n' ' ')
    te=$("${BASH_BIN:-bash}" "$K" core-tun --config tests/fixtures/sing-box-edge.json 2>/dev/null | tr '\n' ' ')
    [[ $te == "sbtun " && -n $t ]] || { echo "FAIL [$os]: sing-box core-tun <$t> <$te>"; exit 1; }
  else
    te=$("${BASH_BIN:-bash}" "$K" core-tun --config tests/fixtures/sing-box-edge.json 2>/dev/null | tr '\n' ' ')
    [[ $te == "net 10.66.0.0/30 " ]] || { echo "FAIL [$os]: sing-box core-tun <$te>"; exit 1; }
  fi
  echo "PASS [$os] sing-box"
done

# macOS reads the core's options from its ps line, where paths may hold spaces: short and long forms, OPT=VALUE
eval "$(sed -n '/^opt_value() {/,/^}/p' killswitch/macos/airtight.sh)"
args='/opt/homebrew/opt/sing-box/bin/sing-box run --config /opt/homebrew/etc/sing-box/config.json --directory /opt/homebrew/var/lib/sing-box'
got="$(opt_value "$args" '-f|-c|--config')|$(opt_value "$args" '-d|-D|--directory')|$(opt_value "$args" '-C|--config-directory')"
args2='/Applications/X.app/mihomo -d /Users/a/Library/Application Support/x -f /Users/a/Library/Application Support/x/c.yaml'
got2="$(opt_value "$args2" '-d|-D|--directory')|$(opt_value "$args2" '-f|-c|--config')|$(opt_value "sing-box run -C /etc/sb --config=/etc/sb/a.json" '-f|-c|--config')|$(opt_value "sing-box -C /etc/sing-box run" '-C|--config-directory')"
if [[ $got != "/opt/homebrew/etc/sing-box/config.json|/opt/homebrew/var/lib/sing-box|" ||
      $got2 != "/Users/a/Library/Application Support/x|/Users/a/Library/Application Support/x/c.yaml|/etc/sb/a.json|/etc/sing-box" ]]; then
  echo "FAIL [macos]: core options <$got> <$got2>"; exit 1
fi
echo "PASS [macos] core options"

# bash 3.2 (macOS) reads a byte of 。or：right after $NAME as part of the name, so "$X：" is an
# unbound variable under set -u. Every variable directly before a non-ASCII character needs braces.
for os in linux macos; do
  bad=$(LC_ALL=C grep -nE '\$[A-Za-z_][A-Za-z0-9_]*[^ -~[:space:]]' "killswitch/$os/airtight.sh" || true)
  [[ -z $bad ]] || { echo "FAIL [$os]: write \${NAME} before a non-ASCII character:"; echo "$bad"; exit 1; }
  echo "PASS [$os] braces before non-ASCII"
done
