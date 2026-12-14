#!/bin/bash
# ==============================================================================
# Airtight kill switch for macOS (pf)
#
# Only utun, LAN, first-hop proxy nodes and bootstrap DNS may leave through the physical
# network cards. If the proxy dies, utun goes with it and nothing gets out. pf out rules
# also cover Internet Sharing and VM NAT. Rules load as anchor com.apple/250.Airtight;
# /etc/pf.conf is not modified.
#
# Usage:
#   sudo ./airtight.sh detect                  find the running core, its config and utun
#   sudo ./airtight.sh doctor                  check this Mac for system-level leak paths
#   sudo ./airtight.sh selftest [--to IP:PORT] with the switch on, try to leave around the TUN and count what gets out
#   sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
#   sudo ./airtight.sh up --config FILE [--nodes nodes.txt] [--no-lan] [--allow-lan-dns] [--no-core-direct]
#        [--any-tun] [--tun NAME|CIDR] [--allow-vpn HOST] [--trusted-lan]
#   sudo ./airtight.sh trust [LABEL] | untrust [MAC|--all] | networks
#                                              mark this network (its gateway) as trusted, unmark it, list them
#   sudo ./airtight.sh policy [set KEY VALUE | reset] [--apply]
#                                              options every up adds: trusted-lan on|off, any-tun on|off,
#                                              allow-vpn "HOST ...", tun "NAME|CIDR ..." (empty value clears)
#   sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
#   sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
#   sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
#   sudo ./airtight.sh refresh | down | status
#   sudo ./airtight.sh install | uninstall     protect from boot with a LaunchDaemon
#   sudo ./airtight.sh guard [--loop]          check the rules (once, or all the time) and re-arm them from the saved set
#   sudo ./airtight.sh guard-install | guard-uninstall      a LaunchDaemon that runs guard --loop
#   sudo ./airtight.sh helper-install --user NAME | helper-uninstall
#                                              let one user run a fixed list of commands without a password (off by default)
#
# Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
# ==============================================================================
set -euo pipefail
# A fixed PATH: under sudo (the helper) the caller's PATH must not pick the tools this script runs as root
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH

ANCHOR="com.apple/250.Airtight"
STATE_DIR="/Library/Application Support/Airtight"
ARGS_FILE="$STATE_DIR/macos.args"

# A world-readable marker, so the desktop app can show on/off without administrator rights
mark_active() { mkdir -p "$STATE_DIR"; chmod 755 "$STATE_DIR" 2>/dev/null || true; date -u +%Y-%m-%dT%H:%M:%SZ > "$STATE_DIR/active"; chmod 644 "$STATE_DIR/active"; }
NODES_CACHE="$STATE_DIR/nodes.resolved"
BOOT_CACHE="$STATE_DIR/boot.resolved"
LAND_CACHE="$STATE_DIR/landings.resolved"
LAND_ADDRS=()
# What the rules let out on utun (pinned to the core's own TUN at up), another VPN's servers (--allow-vpn)
TUN_CACHE="$STATE_DIR/tun.allowed"
VPN_CACHE="$STATE_DIR/vpn.resolved"
VPN_ADDRS=()
# Trusted networks (--trusted-lan): the LAN is open only on a network whose gateway is in this list.
# Up renders both rule sets; guard swaps between them when the network changes, never anything else.
NET_TRUST="$STATE_DIR/trusted-networks"
VARIANT_LAN="$STATE_DIR/rules-lan.pf"
VARIANT_NOLAN="$STATE_DIR/rules-nolan.pf"
VARIANT_SUM="$STATE_DIR/variants.sha256"
PROFILE_FILE="$STATE_DIR/profile"
# Policy: options that every up adds to its own (set with "policy set"; root-owned, read only when not writable
# by anyone else). It lets the desktop app and the helper's fixed "up --config auto" use them.
POLICY_FILE="$STATE_DIR/policy"
POLICY_KEYS="trusted-lan any-tun allow-vpn tun"
TOKEN_FILE="$STATE_DIR/pf.token"
PLIST="/Library/LaunchDaemons/dev.airtight.killswitch.plist"
# The last rule set that was applied, kept for guard: the file, its checksum, the fingerprint of the
# loaded rules and tables, and the network cards that were up
RULES_FILE="$STATE_DIR/rules.pf"
RULES_SUM="$STATE_DIR/rules.sha256"
FP_FILE="$STATE_DIR/rules.fp"
IFACES_FILE="$STATE_DIR/ifaces"
LOCK_DIR="$STATE_DIR/.lock"
TABLES="airtight_nodes airtight_boot airtight_lan airtight_land airtight_vpn"
GUARD_STATUS="$STATE_DIR/guard.json"
# The last leak test guard ran by itself (after a network change or a wake)
SELFTEST_STATUS="$STATE_DIR/selftest.json"
GUARD_LABEL="dev.airtight.guard"
GUARD_PLIST="/Library/LaunchDaemons/$GUARD_LABEL.plist"
# The installed copy that guard and the helper run. It stays while either one uses it;
# whichever is uninstalled last removes it.
COPY_DIR="$STATE_DIR/bin"
COPY="$COPY_DIR/airtight.sh"
SUDOERS_FILE="/etc/sudoers.d/airtight"
HELPER_JSON="$STATE_DIR/helper.json"
HELPER_CMDS=("up --config auto" "up --config auto --no-core-direct" "down" "pause 120" "refresh" "status" "guard" "trust" "untrust")

BOOTSTRAP_V4=(223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29)
LAN=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255 fe80::/10 fc00::/7 ff00::/8)
CORE_RE='^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore|sing-box)$'

# What the rules let out on utun, one entry each: "any" (every utun), "dev NAME" (one card), "net CIDR"
# (any utun, from that source network). macOS numbers its utun cards as they come, so the core's own TUN is
# told by its address (mihomo: 198.18.0.1/30, and fdfe:dcba:9876::1/126 with ipv6 on), not by a name.
TUN_ALLOW=(any) TUN_EXTRA=() VPN_HOSTS=()
TUN_DEF4=198.18.0.1/30 TUN_DEF6=fdfe:dcba:9876::1/126

OPT_LAN=yes OPT_LAN_DNS=no OPT_CORE=yes OPT_ANY_TUN=no OPT_TRUSTED_LAN=no

# Language: English by default, Chinese when AIRTIGHT_LANG or the locale starts with "zh".
# Under sudo, pass it through: sudo AIRTIGHT_LANG=zh ./airtight.sh ...
case "${AIRTIGHT_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in zh*|ZH*) AT_LANG=zh ;; *) AT_LANG=en ;; esac
L() { if [[ $AT_LANG == zh ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
usage() {
  if [[ $AT_LANG == zh ]]; then cat <<'EOF'
Airtight kill switch · macOS（pf）

模型与 Linux 相同：物理网卡出站白名单。只放行 utun / 局域网 / 第一跳节点 / 引导 DNS，
代理进程被杀后 utun 消失 → 全部断网。pf 的 out 规则同样作用于「互联网共享」与虚拟机 NAT 流量。
规则以锚点 com.apple/250.Airtight 加载，不改动 /etc/pf.conf。

用法：
  sudo ./airtight.sh detect                  识别运行中的客户端/内核、配置文件、utun
  sudo ./airtight.sh doctor                  检查本机的系统级泄漏隐患
  sudo ./airtight.sh selftest [--to IP:端口]  开启后绕开 TUN 实际试着往外连，数一数漏出去几次（不改任何东西）
  sudo ./airtight.sh up --config auto        自动从运行中的内核读取配置（推荐）
  sudo ./airtight.sh up --config FILE [--nodes nodes.txt] [--no-lan] [--allow-lan-dns] [--no-core-direct]
        选项：--any-tun          接受任意 utun（默认只放行配置里内核自己的 TUN，按它的地址识别）
             --tun 名称|网段     另外放行这块网卡，或 utun 上来自这个网段的流量
             --allow-vpn 主机   同时放行另一个 VPN 的服务器（可重复）；它的网卡用 --tun 名称 放行
             --trusted-lan      只在用 trust 标记过的网络上放行局域网
  sudo ./airtight.sh trust [备注] | untrust [MAC|--all] | networks
                                             把当前网络（按网关）标为可信 / 取消 / 列出
  sudo ./airtight.sh policy [set 键 值 | reset] [--apply]
                                             每次 up 都会加上的选项：trusted-lan on|off、any-tun on|off、
                                             allow-vpn "主机 ..."、tun "名称|网段 ..."（值为空即清除）
  sudo ./airtight.sh nodes --config auto     预览将被放行的第一跳地址
  sudo ./airtight.sh boot-dns --config auto  预览将被放行的引导 DNS（从配置中读取）
  sudo ./airtight.sh pause 120               临时放行（Wi-Fi 认证页），到时或 Ctrl-C 自动恢复
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     LaunchDaemon 开机兜底
  sudo ./airtight.sh guard [--loop]          检查规则（一次，或持续检查），被改动时用上次保存的规则重新加固
                                             只恢复或收紧：不重新解析 DNS，不新增放行地址；防护未开启时什么都不做
  sudo ./airtight.sh guard-install | guard-uninstall
                                             LaunchDaemon（dev.airtight.guard）持续运行 guard --loop
                                             状态写在 /Library/Application Support/Airtight/guard.json
  sudo ./airtight.sh helper-install --user NAME | helper-uninstall
                                             （默认关闭）允许一个用户免密码执行固定的几条命令：
                                             up --config auto [--no-core-direct]、down、pause 120、refresh、status、guard、
                                             trust、untrust（均不带参数）
                                             不开端口，不接受调用者的参数

guard 与 helper 运行同一份已安装的副本 /Library/Application Support/Airtight/bin/airtight.sh
（root 所有，仅 root 可写）；两者都卸载后才删除这份副本。

语言：默认英文；AIRTIGHT_LANG=zh 或系统语言为 zh_* 时显示中文。
EOF
  else cat <<'EOF'
Airtight kill switch for macOS (pf)

Only utun, LAN, first-hop proxy nodes and bootstrap DNS may leave through the physical
network cards. If the proxy dies, utun goes with it and nothing gets out. pf out rules
also cover Internet Sharing and VM NAT. Rules load as anchor com.apple/250.Airtight;
/etc/pf.conf is not modified.

Usage:
  sudo ./airtight.sh detect                  find the running core, its config and utun
  sudo ./airtight.sh doctor                  check this Mac for system-level leak paths
  sudo ./airtight.sh selftest [--to IP:PORT] with the switch on, try to leave around the TUN and count what gets out
  sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
  sudo ./airtight.sh up --config FILE [--nodes nodes.txt] [--no-lan] [--allow-lan-dns] [--no-core-direct]
        options: --any-tun          accept any utun (default: only the core's own TUN, told by its address in the config)
                 --tun NAME|CIDR    let this card out too, or traffic on utun from this source network
                 --allow-vpn HOST   let another VPN's server through too (repeat for more); add --tun NAME for its card
                 --trusted-lan      open the LAN only on networks marked with "trust"
  sudo ./airtight.sh trust [LABEL] | untrust [MAC|--all] | networks
                                             mark this network (its gateway) as trusted, unmark it, list them
  sudo ./airtight.sh policy [set KEY VALUE | reset] [--apply]
                                             options every up adds: trusted-lan on|off, any-tun on|off,
                                             allow-vpn "HOST ...", tun "NAME|CIDR ..." (empty value clears)
  sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
  sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
  sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     protect from boot with a LaunchDaemon
  sudo ./airtight.sh guard [--loop]          check the rules (once, or all the time) and re-arm them from the saved
                                             set if they were changed. Only restores or tightens: no new DNS lookups,
                                             no new allowed addresses; does nothing while protection is off
  sudo ./airtight.sh guard-install | guard-uninstall
                                             a LaunchDaemon (dev.airtight.guard) that runs guard --loop;
                                             its status is in /Library/Application Support/Airtight/guard.json
  sudo ./airtight.sh helper-install --user NAME | helper-uninstall
                                             (off by default) let one user run a fixed list of commands without a
                                             password: up --config auto [--no-core-direct], down, pause 120, refresh,
                                             status, guard, trust, untrust. No network port, no arguments from the caller

guard and the helper run the same installed copy, /Library/Application Support/Airtight/bin/airtight.sh
(root-owned, writable only by root); it is removed when both are uninstalled.

Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
EOF
  fi
}

die()  { echo "airtight: $*" >&2; exit 1; }
info() { echo "airtight: $*"; }
note() { echo "airtight: $*" >&2; }
need_root() { [[ $EUID -eq 0 ]] || die "$(L "Root privileges required (run with sudo)" "需要 root 权限（sudo）")"; }

IP4_RE='^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'
IP6_RE='^[0-9a-fA-F.]*:[0-9a-fA-F:.]*(/[0-9]{1,3})?$'     # hex, dots and at least one colon
HOST_RE='^[A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9])?$'
is_ip() { [[ $1 =~ $IP4_RE || $1 =~ $IP6_RE ]]; }
is_ip_any() { is_ip "$1"; }
V4_RE='^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
V6_RE='^[0-9a-fA-F:]+$'
NUM_RE='^[0-9]{1,3}$'
HEX4_RE='^[0-9a-fA-F]{1,4}$'
IFNAME_RE='^[a-z][a-z0-9]{0,14}$'       # a macOS network card or interface group: en0, utun3, ipsec0, utun
UTUN_RE='^utun[0-9]{1,5}$'
VPN_RE='^[A-Za-z0-9.:_/-]{1,253}$'
MAC_RE='^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
MAC_LOOSE_RE='^[0-9a-f]{1,2}(:[0-9a-f]{1,2}){5}$'   # arp drops leading zeros: 0:1c:42:0:0:8

# An address or CIDR → its network in CIDR form (198.18.0.1/30 → 198.18.0.0/30; a bare address is a host).
# Strict: IPv4 octets and prefix lengths in range, IPv6 hex groups only (no zone, no embedded IPv4).
cidr_net() {
  local a=$1 n="" o ip m i bits v best=-1 bl=0 cur=-1 cl=0 out="" head tail
  local -a g=() hg=() tg=()
  if [[ $a == */* ]]; then n=${a#*/}; a=${a%%/*}; [[ $n =~ $NUM_RE ]] || return 1; n=$((10#$n)); fi
  if [[ $a =~ $V4_RE ]]; then
    IFS=. read -r -a g <<< "$a"
    for o in "${g[@]}"; do (( 10#$o <= 255 )) || return 1; done
    [[ -n $n ]] || n=32
    (( n <= 32 )) || return 1
    ip=$(( (10#${g[0]} << 24) | (10#${g[1]} << 16) | (10#${g[2]} << 8) | 10#${g[3]} ))
    m=$(( n == 0 ? 0 : (0xffffffff << (32 - n)) & 0xffffffff ))
    ip=$(( ip & m ))
    printf '%d.%d.%d.%d/%d\n' $(( (ip >> 24) & 255 )) $(( (ip >> 16) & 255 )) $(( (ip >> 8) & 255 )) $(( ip & 255 )) "$n"
    return 0
  fi
  [[ $a =~ $V6_RE && $a == *:* ]] || return 1
  if [[ $a == :* && $a != ::* ]] || [[ $a == *: && $a != *:: ]]; then return 1; fi
  if [[ $a == *::* ]]; then
    head=${a%%::*}; tail=${a#*::}
    [[ $tail != *::* ]] || return 1
    [[ -z $head ]] || IFS=: read -r -a hg <<< "$head"
    [[ -z $tail ]] || IFS=: read -r -a tg <<< "$tail"
    (( ${#hg[@]} + ${#tg[@]} <= 7 )) || return 1
    g=(${hg[@]+"${hg[@]}"})
    for (( i = ${#hg[@]} + ${#tg[@]}; i < 8; i++ )); do g+=(0); done
    g+=(${tg[@]+"${tg[@]}"})
  else
    IFS=: read -r -a g <<< "$a"
  fi
  [[ ${#g[@]} -eq 8 ]] || return 1
  [[ -n $n ]] || n=128
  (( n <= 128 )) || return 1
  for (( i = 0; i < 8; i++ )); do
    [[ ${g[i]} =~ $HEX4_RE ]] || return 1
    bits=$(( n - 16 * i )); v=$(( 16#${g[i]} ))
    if (( bits <= 0 )); then v=0; elif (( bits < 16 )); then v=$(( v & ((0xffff << (16 - bits)) & 0xffff) )); fi
    g[i]=$(printf '%x' "$v")
    if [[ ${g[i]} == 0 ]]; then
      if (( cur < 0 )); then cur=$i; cl=1; else cl=$((cl + 1)); fi
      if (( cl > bl )); then best=$cur; bl=$cl; fi
    else cur=-1; cl=0; fi
  done
  if (( bl >= 2 )); then   # the longest run of zero groups becomes "::", as pfctl prints it (RFC 5952)
    for (( i = 0; i < best; i++ )); do out="$out${out:+:}${g[i]}"; done
    out="$out::"; v=""
    for (( i = best + bl; i < 8; i++ )); do v="$v${v:+:}${g[i]}"; done
    out="$out$v"
  else
    for (( i = 0; i < 8; i++ )); do out="$out${out:+:}${g[i]}"; done
  fi
  echo "$out/$n"
}

# A --allow-vpn value: a host name or an address (or CIDR), never one that lets everything out
vpn_ok() { [[ $1 =~ $VPN_RE ]] && { is_ip "$1" || [[ $1 =~ $HOST_RE ]]; } && [[ $1 != */0 ]]; }
# A --tun value → "dev NAME" (a card or interface group) or "net CIDR" (traffic on utun from that network)
tun_spec() {
  local c
  if [[ $1 =~ $IFNAME_RE ]]; then echo "dev $1"
  elif c=$(cidr_net "$1"); then echo "net $c"
  else return 1; fi
}
# One entry of what the rules let out on utun, as the cache holds it: well formed, or skipped
tun_entry_ok() {
  case $1 in
    any) return 0 ;;
    "dev "*) [[ ${1#dev } =~ $IFNAME_RE ]] ;;
    "net "*) [[ $(cidr_net "${1#net }" 2>/dev/null) == "${1#net }" ]] ;;
    *) return 1 ;;
  esac
}
# A MAC address in the one form the trusted list uses: lower case, two digits a byte
norm_mac() {
  local m o out=""; local -a b=()
  m=$(printf '%s' "$1" | tr 'A-F' 'a-f')
  [[ $m =~ $MAC_LOOSE_RE ]] || return 1
  IFS=: read -r -a b <<< "$m"
  for o in "${b[@]}"; do out="$out${out:+:}$(printf '%02x' "0x$o")"; done
  [[ $out =~ $MAC_RE && $out != 00:00:00:00:00:00 && $out != ff:ff:ff:ff:ff:ff ]] || return 1
  echo "$out"
}

# ------------------------------------------------------------------ node parsing
IFS= read -r -d '' AWK_PROG <<'AWK' || true
function flush(   s, land) {
  if (item == "") return
  land = (item ~ /dialer-proxy:[ \t]*[^ \t,}]/)
  if ((mode == "first" && !land) || (mode == "landing" && land)) {
    if (match(item, /[ \t{,]server:[ \t]*["']?[^"',} \t]+/)) {
      s = substr(item, RSTART + 1, RLENGTH - 1)
      sub(/^server:[ \t]*["']?/, "", s)
      print s
    }
  }
  item = ""
}
/^[^ \t#-]/ { flush(); inlist = ($0 ~ /^proxies:[ \t]*$/); itemindent = -1; next }
inlist {
  if (match($0, /^[ ]*- /)) {
    if (itemindent < 0) itemindent = RLENGTH
    if (RLENGTH == itemindent) { flush(); item = " " $0; next }
  }
  item = item " " $0
}
END { flush() }
AWK

# A sing-box config is JSON: the same facts come from a small tokenizer (no jq or python needed)
IFS= read -r -d '' JSON_AWK <<'AWK' || true
# sing-box config (JSON) → "first|landing|boot|mark<TAB>value" and "tun<TAB>device<TAB>v4<TAB>v6" lines. A small tokenizer,
# no other tools, run with LC_ALL=C. It takes what sing-box takes (comments, keys in any case, \u escapes) and gives up,
# printing nothing, on anything else: a config misread here could let a landing out directly.
function fail(why) { printf "airtight: cannot read %s as a sing-box config (%s)\n", FILENAME, why > "/dev/stderr"; bad = 1; exit 2 }
function hex(h,   k, v) { v = 0; for (k = 1; k <= 4; k++) v = v * 16 + index("0123456789abcdef", tolower(substr(h, k, 1))) - 1; return v }
function jstr(   c, h, out) {
  out = ""; i++
  while (i <= n) {
    c = C[i]
    if (c == "\"") { i++; return out }
    if (c == "\\") {
      c = C[i + 1]
      if (c == "u") {
        h = C[i + 2] C[i + 3] C[i + 4] C[i + 5]
        if (h !~ /^[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]$/) fail("a bad \\u escape")
        # an escaped ASCII letter reads as itself; anything wider stays as written, so it can only fail to match
        if (hex(h) >= 32 && hex(h) < 127) out = out sprintf("%c", hex(h)); else out = out "\\u" h
        i += 6; continue
      }
      out = out (c == "n" ? "\n" : c == "t" ? "\t" : c); i += 2; continue
    }
    out = out c; i++
  }
  fail("a string with no end")
}
function value(v,   k) {
  k = KEY[d]; KEY[d] = ""
  if (d == 3 && K[2] == "outbounds") { if (k == "type" || k == "tag" || k == "server" || k == "detour") OB[k] = v }
  else if (d == 3 && K[2] == "endpoints") { if (k == "type" || k == "tag" || k == "detour") OB[k] = v }
  else if (d == 5 && K[2] == "endpoints" && K[4] == "peers") { if (k == "address") PEERS = PEERS " " v }
  else if (d == 4 && K[2] == "dns" && K[3] == "servers") { if (k == "server" || k == "address" || k == "detour" || k == "type") DS[k] = v }
  else if (d == 3 && K[2] == "inbounds") { if (k == "type" || k == "interface_name") IN[k] = v; else if (k ~ /^(address|inet[46]_address)$/) addr(v) }
  else if (d == 4 && K[2] == "inbounds" && K[4] ~ /^(address|inet[46]_address)$/) addr(v)
  else if (d == 2 && K[2] == "route" && k == "default_mark") OUT[++NO] = "mark\t" v
}
function addr(v) { if (v ~ /:/) { if (IN["v6"] == "") IN["v6"] = v } else if (IN["v4"] == "") IN["v4"] = v }
function open_(c) {
  if (d > 0 && WANT[d] != "value") fail("a value out of place")
  if (d == 0 && SEEN++) fail("text outside the braces")
  d++; T[d] = c; KEY[d] = ""; WANT[d] = (c == "{") ? "key" : "value"
  K[d] = (T[d - 1] == "{") ? KEY[d - 1] : ""
  if (d == 3 && (K[2] == "outbounds" || K[2] == "endpoints")) { split("", OB); PEERS = "" }
  if (d == 4 && K[2] == "dns" && K[3] == "servers") split("", DS)
  if (d == 3 && K[2] == "inbounds") split("", IN)
}
function close_(c,   a, m, p) {
  if (d < 1 || (c == "}") != (T[d] == "{")) fail("brackets that don't match")
  if (d == 3 && K[2] == "outbounds" && OB["tag"] != "") {
    if (OB["tag"] in TYPE) fail("two outbounds with the same tag")   # sing-box refuses this: here it can only be a misreading
    TYPE[OB["tag"]] = OB["type"]
    if (OB["server"] != "") { NN++; NS[NN] = OB["server"]; ND[NN] = OB["detour"] }
  }
  if (d == 3 && K[2] == "endpoints") {
    m = split(PEERS, a, " ")
    for (p = 1; p <= m; p++) { NN++; NS[NN] = a[p]; ND[NN] = OB["detour"] }
  }
  if (d == 4 && K[2] == "dns" && K[3] == "servers" && DS["detour"] == "") {
    a[1] = DS["server"] != "" ? DS["server"] : DS["address"]
    if (match(a[1], /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) OUT[++NO] = "boot\t" substr(a[1], RSTART, RLENGTH)
  }
  if (d == 3 && K[2] == "inbounds" && IN["type"] == "tun") OUT[++NO] = "tun\t" IN["interface_name"] "\t" IN["v4"] "\t" IN["v6"]
  KEY[d] = ""; d--
  if (d > 0) { KEY[d] = ""; WANT[d] = "done" }
}
{ s = s $0 "\n" }
END {
  if (bad) exit 2
  n = split(s, C, ""); i = 1; d = 0; T[0] = ""
  while (i <= n) {
    c = C[i]
    if (c == " " || c == "\t" || c == "\n" || c == "\r") { i++; continue }
    if (c == "/" && C[i + 1] == "/") { while (i <= n && C[i] != "\n") i++; continue }
    if (c == "/" && C[i + 1] == "*") { i += 2; while (i <= n && !(C[i] == "*" && C[i + 1] == "/")) i++; if (i > n) fail("a comment with no end"); i += 2; continue }
    if (c == "{" || c == "[") { open_(c); i++; continue }
    if (c == "}" || c == "]") { close_(c); i++; continue }
    if (d == 0) fail("text outside the braces")
    if (c == ",") { WANT[d] = (T[d] == "{") ? "key" : "value"; KEY[d] = ""; i++; continue }
    if (c == ":") { if (T[d] != "{" || WANT[d] != "colon") fail("a stray colon"); WANT[d] = "value"; i++; continue }
    if (c == "\"") {
      v = jstr()
      if (T[d] == "{" && WANT[d] == "key") { KEY[d] = tolower(v); WANT[d] = "colon"; continue }   # Go matches keys in any case
      if (WANT[d] != "value") fail("a string out of place")
      value(v); WANT[d] = "done"; continue
    }
    if (c ~ /[-0-9tfn]/) {
      j = i; v = ""
      while (j <= n && C[j] ~ /[-+.0-9a-zA-Z]/) v = v C[j++]
      if (v !~ /^(-?[0-9][0-9.eE+-]*|true|false|null)$/ || WANT[d] != "value") fail("an unexpected word: " v)
      value(v == "null" ? "" : v); WANT[d] = "done"; i = j; continue
    }
    fail("an unexpected character: " c)
  }
  if (d != 0) fail("brackets that don't match")
  for (k = 1; k <= NO; k++) print OUT[k]
  # a node whose detour is another proxy is a landing: it is reached only through that one
  for (k = 1; k <= NN; k++) print ((ND[k] != "" && TYPE[ND[k]] != "direct") ? "landing" : "first") "\t" NS[k]
}
AWK

is_json() { [[ $(LC_ALL=C awk 'NF { print substr($1, 1, 2); exit }' "$1" 2>/dev/null) =~ ^(\{|//|/\*) ]]; }   # sing-box allows comments
json_facts() { LC_ALL=C awk "$JSON_AWK" "$1"; }   # one file → "kind<TAB>value…" lines

extract_servers() {
  local mode=$1 f; shift
  for f in "$@"; do
    [[ -r $f ]] || die "$(L "Cannot read config: $f" "无法读取配置：$f")"
    if is_json "$f"; then json_facts "$f" | awk -F '\t' -v m="$mode" '$1 == m { print $2 }'
    else awk -v mode="$mode" "$AWK_PROG" "$f"; fi
  done
}

resolve_host() {
  local h=$1
  if is_ip "$h"; then echo "$h"; return; fi
  # Only plausible host names reach dig (a value such as "-f/some/file" would be read as an option)
  [[ $h =~ $HOST_RE ]] || return 0
  { dig +short -t A -q "$h"; dig +short -t AAAA -q "$h"; } 2>/dev/null | grep -E '^[0-9a-fA-F:.]+$' | grep -E '[.:]' || true
}

# ------------------------------------------------------------------ client detection
core_processes() {  # prints "pid name"
  ps -axo pid=,comm= 2>/dev/null | while read -r pid path; do
    local name=${path##*/}
    [[ $name =~ $CORE_RE ]] && echo "$pid $name"
  done
  return 0
}

# The value of the first option matching NAMES (an ERE alternation) in a command line, up to the next option;
# "OPT VALUE" or "OPT=VALUE". Values may contain spaces (Application Support), as ps joins the arguments.
opt_value() {
  local re=" ($2)[ =](.*)" v
  [[ $1 =~ $re ]] || return 0
  v=${BASH_REMATCH[2]}
  v=${v%% -[a-zA-Z-]*}
  [[ $v =~ ^(.*)\ (run|check|format|merge)$ ]] && v=${BASH_REMATCH[1]}   # sing-box -c FILE run: global options come first
  printf '%s' "$v"
}

core_args() {  # pid → "dir<TAB>file" (mihomo: -d DIR -f FILE; sing-box: -D/--directory DIR, -c/--config FILE,
               # -C/--config-directory DIR, which names the configs and so wins over the working directory)
  local args dir cdir file
  args=$(ps -o args= -p "$1" 2>/dev/null) || return 0
  dir=$(opt_value "$args" '-d|-D|--directory')
  cdir=$(opt_value "$args" '-C|--config-directory')
  file=$(opt_value "$args" '-f|-c|--config')
  [[ -z $dir ]] && dir=$(lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -1)
  [[ -n $file && $file != /* && -n $dir ]] && file="$dir/$file"   # relative to the working directory
  [[ -n $cdir ]] && dir=$cdir
  [[ -z $file && -n $dir && -r $dir/config.yaml ]] && file="$dir/config.yaml"
  [[ -z $file && -n $dir && -r $dir/config.json ]] && file="$dir/config.json"
  printf '%s\t%s\n' "$dir" "$file"
}

user_home() {
  dscl . -read "/Users/${SUDO_USER:-$(id -un)}" NFSHomeDirectory 2>/dev/null | awk '{print $2}'
}

known_dirs() {
  local h; h=$(user_home)
  printf '%s\n' \
    "$h/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev" \
    "$h/Library/Application Support/mihomo-party" \
    "$h/Library/Application Support/clash-party" \
    "$h/Library/Application Support/com.follow.clash" \
    "$h/.config/mihomo" "$h/.config/clash" \
    "$h/.config/sing-box" /opt/homebrew/etc/sing-box /usr/local/etc/sing-box
}

yaml_with_proxies() {  # dir → proxy configs: mihomo YAML with proxies, sing-box JSON with outbounds (absolute dirs only, so find never reads one as an option)
  [[ $1 == /* ]] || return 0
  find "$1" -maxdepth 3 -name '*.yaml' -size -20M -exec grep -l '^proxies:' {} + 2>/dev/null || true
  find "$1" -maxdepth 3 -name '*.json' -size -20M -exec grep -l '"outbounds"' {} + 2>/dev/null || true
}

auto_configs() {
  local pid name dir file found=""
  while read -r pid name; do
    IFS=$'\t' read -r dir file < <(core_args "$pid")
    if [[ -n $file && -r $file ]]; then echo "$file"; found=1; fi
    if [[ -n $dir && -d $dir ]]; then yaml_with_proxies "$dir"; found=1; fi
  done < <(core_processes)
  if [[ -z $found ]]; then
    while read -r dir; do [[ -d $dir ]] && yaml_with_proxies "$dir"; done < <(known_dirs)
  fi
  return 0
}

# Bootstrap DNS from the config: IPv4 addresses under dns.default-nameserver and
# dns.proxy-server-nameserver (sing-box: the DNS servers that go direct). These resolve node domains before the proxy is up.
extract_boot() {
  local f
  for f in "$@"; do
    if is_json "$f"; then json_facts "$f" | awk -F '\t' '$1 == "boot" { print $2 }'; continue; fi
    awk '
      /^[^ \t#]/ { indns = ($0 ~ /^dns:[ \t]*$/); key = 0; next }
      !indns { next }
      /^  [A-Za-z-]+:/ { key = ($0 ~ /^  (default-nameserver|proxy-server-nameserver):/) }
      key { s = $0; while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) { print substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH) } }
    ' "$f"
  done | sort -u
}

# Config files named by --config (auto expands to the running core's configs), one per line
config_files() {
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config) if [[ ${2:-} == auto ]]; then auto_configs | sort -u; else echo "${2:-}"; fi; shift 2 ;;
      *) shift ;;
    esac
  done
}

# Landing addresses of chain proxies (resolved). Nothing may reach them directly, not even the core.
landing_addrs() {
  local -a files=(); local f line
  while IFS= read -r f; do [[ -n $f && -r $f ]] && files+=("$f"); done < <(config_files "$@")
  [[ ${#files[@]} -gt 0 ]] || return 0
  extract_servers landing "${files[@]}" | sort -u | while read -r line; do resolve_host "$line"; done | sort -u
}

# Use the config's bootstrap DNS when it names any; otherwise keep the built-in list
load_boot() {
  local -a boot_found=(); local l f
  local -a files=()
  while IFS= read -r f; do [[ -n $f && -r $f ]] && files+=("$f"); done < <(config_files "$@")
  if [[ ${#files[@]} -gt 0 ]]; then
    while IFS= read -r l; do [[ -n $l ]] && boot_found+=("$l"); done < <(extract_boot "${files[@]}")
  fi
  if [[ ${#boot_found[@]} -gt 0 ]]; then
    BOOTSTRAP_V4=("${boot_found[@]}")
    note "$(L "Bootstrap DNS from the config: ${boot_found[*]}" "使用配置中的引导 DNS：${boot_found[*]}")"
  fi
}

collect_nodes() {
  local -a configs=(); local nodes_file="" line f
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config)
        if [[ $2 == auto ]]; then
          local n=0
          while IFS= read -r f; do [[ -n $f ]] && { configs+=("$f"); n=$((n+1)); }; done < <(auto_configs | sort -u)
          [[ $n -gt 0 ]] || die "$(L "No config found automatically: start your proxy client first, or pass --config FILE" "未自动识别到配置：请先启动代理客户端，或用 --config 指定文件")"
          note "$(L "Found $n config file(s)" "自动识别到 $n 个配置文件")"
        else
          configs+=("$2")
        fi
        shift 2 ;;
      --nodes) nodes_file=$2; shift 2 ;;
      *) shift ;;
    esac
  done
  local first land
  first=$({
    [[ ${#configs[@]} -gt 0 ]] && extract_servers first "${configs[@]}"
    if [[ -n $nodes_file ]]; then grep -vE '^[[:space:]]*(#|$)' "$nodes_file"; fi
  } | sort -u | while read -r line; do resolve_host "$line"; done | sort -u)
  land=""
  if [[ ${#configs[@]} -gt 0 ]]; then
    local hosts; hosts=$(extract_servers landing "${configs[@]}" | sort -u)
    if [[ -n $hosts ]]; then
      while read -r line; do
        is_ip_any "$line" || note "$(L "Warning: landing node $line is a domain, so resolving it goes through local DNS (use an IP instead)" "警告：落地节点 $line 使用域名，解析会经过本地 DNS（建议改写为 IP）")"
      done <<< "$hosts"
      land=$(while read -r line; do resolve_host "$line"; done <<< "$hosts" | sort -u)
      note "$(L "Found $(grep -c . <<< "$land") landing address(es) (chain proxy): only first hops are allowed, landings never go direct" "识别到 $(grep -c . <<< "$land") 个落地地址（链式代理）：只放行第一跳，落地不允许直连")"
    fi
  fi
  if [[ -n $land ]]; then
    local both; both=$(comm -12 <(echo "$first") <(echo "$land"))
    [[ -n $both ]] && note "$(L "Warning: these addresses are both a first hop and a landing, so they are treated as landings (not allowed): $(echo "$both" | tr '\n' ' ')" "警告：以下地址同时是第一跳与落地，已按落地处理（不放行）：$(echo "$both" | tr '\n' ' ')")"
    comm -23 <(echo "$first") <(echo "$land") | grep . || true
  else
    echo "$first" | grep . || true
  fi
}

# The config's tun section, one line per file that has one (block or inline form):
# "enable<TAB>device<TAB>inet4-address<TAB>inet6-address<TAB>ipv6", "-" for a value the file does not set
IFS= read -r -d '' TUN_AWK <<'AWK' || true
function emit() {
  if (seen) {
    line = (en ? 1 : 0) "\t" (dev == "" ? "-" : dev) "\t" (v4 == "" ? "-" : v4) "\t" (v6 == "" ? "-" : v6) "\t" (ip6 ? 1 : 0)
    print line
  }
  seen = 0; en = 0; dev = ""; v4 = ""; v6 = ""; ip6 = 0; intun = 0; key = 0
}
function cidr(s, fam) {
  if (fam == 4) { if (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+/)) return substr(s, RSTART, RLENGTH) }
  else if (match(s, /[0-9A-Fa-f]*:[0-9A-Fa-f:]*\/[0-9]+/)) return substr(s, RSTART, RLENGTH)
  return ""
}
FNR == 1 && NR > 1 { emit() }
/^ipv6:[ \t]*true/ { ip6 = 1 }
/^tun:[ \t]*\{/ {
  seen = 1; s = $0
  en = (s ~ /[{, \t]enable:[ \t]*true/)
  if (match(s, /device:[ \t]*["']?[A-Za-z0-9_.-]+/)) { dev = substr(s, RSTART, RLENGTH); sub(/^device:[ \t]*["']?/, "", dev) }
  if (s ~ /inet4[-_]address:/) { t = s; sub(/.*inet4[-_]address:/, "", t); v4 = cidr(t, 4) }
  if (s ~ /inet6[-_]address:/) { t = s; sub(/.*inet6[-_]address:/, "", t); v6 = cidr(t, 6) }
  next
}
/^[^ \t#]/ { intun = ($0 ~ /^tun:[ \t]*(#.*)?$/); if (intun) seen = 1; key = 0; next }
!intun { next }
/^[ \t]*-/ { if (key == 4 && v4 == "") v4 = cidr($0, 4); if (key == 6 && v6 == "") v6 = cidr($0, 6); next }
/^[ \t]+[A-Za-z0-9_-]+:/ { key = 0 }
/^[ \t]+enable:[ \t]*true/ { en = 1 }
/^[ \t]+device:/ { d = $0; sub(/^[ \t]+device:[ \t]*["']?/, "", d); sub(/["']?[ \t]*(#.*)?$/, "", d); dev = d }
/^[ \t]+inet4[-_]address:/ { key = 4; if (v4 == "") v4 = cidr($0, 4) }
/^[ \t]+inet6[-_]address:/ { key = 6; if (v6 == "") v6 = cidr($0, 6) }
END { emit() }
AWK
extract_tun() {  # "enable<TAB>device<TAB>v4<TAB>v6<TAB>ipv6" per config ("-" when not set; sing-box: its tun inbounds)
  local f
  for f in "$@"; do
    if is_json "$f"; then
      json_facts "$f" | awk -F '\t' '$1 == "tun" { print 1 "\t" ($2 == "" ? "-" : $2) "\t" ($3 == "" ? "-" : $3) "\t" ($4 == "" ? "-" : $4) "\t" ($4 == "" ? 0 : 1) }'
    else awk "$TUN_AWK" "$f"; fi
  done
}

# The core's own TUN, from the configs, as entries for TUN_ALLOW: its source network on utun (the config's
# inet4-address, else mihomo's 198.18.0.1/30; the inet6-address too when the config turns ipv6 on), and its
# card when the config names one (utunN). Nothing when no config turns TUN on.
core_tun() {
  local -a files=(); local f en d v4 v6 ip6 c out=""
  while IFS= read -r f; do [[ -n $f && -r $f ]] && files+=("$f"); done < <(config_files "$@")
  [[ ${#files[@]} -gt 0 ]] || return 0
  while IFS=$'\t' read -r en d v4 v6 ip6; do
    [[ $en == 1 ]] || continue
    if [[ $d != - ]]; then
      if [[ $d =~ $UTUN_RE ]]; then out="${out}dev $d"$'\n'
      else note "$(L "The config's TUN device \"$d\" is not a macOS utun name; going by the TUN's address alone" "配置中的 TUN 设备名「${d}」不是 macOS 的 utun 名称，只按 TUN 地址识别")"; fi
    fi
    [[ $v4 != - ]] || v4=$TUN_DEF4
    if c=$(cidr_net "$v4"); then out="${out}net $c"$'\n'
    else out="${out}any"$'\n'; note "$(L "Cannot read the config's TUN address \"$v4\", so every utun is let out" "无法识别配置中的 TUN 地址「${v4}」，放行所有 utun")"; fi
    if [[ $ip6 == 1 ]]; then
      [[ $v6 != - ]] || v6=$TUN_DEF6
      if c=$(cidr_net "$v6"); then out="${out}net $c"$'\n'
      else out="${out}any"$'\n'; note "$(L "Cannot read the config's TUN address \"$v6\", so every utun is let out" "无法识别配置中的 TUN 地址「${v6}」，放行所有 utun")"; fi
    fi
  done < <(extract_tun "${files[@]}")
  printf '%s' "$out" | sort -u
}

# This network, told by its default gateway's MAC address (lower case); nothing when it cannot be told.
# When a VPN has taken the default route (utun, ipsec, ppp), the physical card's own default route counts.
current_net() {
  local gw="" dev="" mac=""
  read -r gw dev < <(route -n get default 2>/dev/null | awk '/^ *gateway:/ { g = $2 } /^ *interface:/ { d = $2 } END { print g, d }') || true
  if [[ -z $dev || $dev == utun* || $dev == ipsec* || $dev == ppp* || ! $gw =~ $V4_RE ]]; then
    gw=""; dev=""
    read -r gw dev < <(netstat -rn -f inet 2>/dev/null | awk '$1 == "default" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
        n = ""; for (i = NF; i > 2; i--) if ($i ~ /^[a-z]+[0-9]+$/) { n = $i; break }
        if (n != "" && n !~ /^(utun|ipsec|ppp|lo)/) { print $2, n; exit } }') || true
  fi
  [[ -n $gw && $gw =~ $V4_RE ]] || return 0
  mac=$(arp -n "$gw" 2>/dev/null | awk -v d="$dev" '{
      m = ""; on = ""
      for (i = 1; i < NF; i++) { if ($i == "at") m = $(i + 1); if ($i == "on") on = $(i + 1) }
      if (m != "" && (d == "" || on == d)) { print m; exit } }')
  mac=$(norm_mac "$mac") && echo "$mac"
  return 0
}
net_trusted() {
  local mac; mac=$(current_net)
  [[ -n $mac && -r $NET_TRUST ]] && awk -v m="$mac" '$1 == m { f = 1 } END { exit !f }' "$NET_TRUST"
}
want_profile() { if net_trusted; then echo lan; else echo nolan; fi; }

# ------------------------------------------------------------------ rules
render_rules() {
  echo "table <airtight_nodes> persist { $* }"
  echo "table <airtight_boot> persist { ${BOOTSTRAP_V4[*]} }"
  echo "table <airtight_lan> persist { ${LAN[*]} }"
  echo "table <airtight_land> persist { ${LAND_ADDRS[*]+${LAND_ADDRS[*]}} }"
  echo "table <airtight_vpn> persist { ${VPN_ADDRS[*]+${VPN_ADDRS[*]}} }"
  # "set skip" is a global option that pf ignores inside an anchor, so loopback needs its own pass rule:
  # without it the local proxy port (127.0.0.1:7890, system proxy mode) and the controller API are blocked.
  echo "pass quick on lo0 all                       # loopback: local proxy ports and the controller API"
  echo "pass in all keep state                      # replies to inbound connections"
  local t c af
  for t in "${TUN_ALLOW[@]}"; do
    case $t in
      any) echo "pass out quick on utun all keep state       # utun interface group: every TUN" ;;
      "dev "*) echo "pass out quick on ${t#dev } all keep state      # this card (the config's TUN device, or --tun NAME)" ;;
      "net "*) c=${t#net }; if [[ $c == *:* ]]; then af=inet6; else af=inet; fi
        echo "pass out quick on utun $af from $c to any keep state   # the core's own TUN, by its address (or --tun CIDR)" ;;
    esac
  done
  echo "block drop out quick to <airtight_land>     # landings: only ever through the front, never direct"
  if [[ $OPT_LAN == yes ]]; then
    if [[ $OPT_LAN_DNS == no ]]; then
      echo "block drop out quick proto { tcp udp } to <airtight_lan> port { 53 853 }   # no DNS to the router around the TUN"
    fi
    echo "pass out quick to <airtight_lan> keep state"
  fi
  # The proxy core runs as root (client service mode or helper) and makes its own connections,
  # DIRECT rules included, on the physical interface. Apps run as your user and stay blocked.
  [[ $OPT_CORE == yes ]] && echo "pass out quick proto { tcp udp } user root keep state   # the proxy core's own connections, DIRECT rules included"
  echo "pass out quick proto udp from any port 68 to any port 67"
  echo "pass out quick to <airtight_nodes> keep state"
  echo "pass out quick to <airtight_vpn> keep state   # another VPN's servers (--allow-vpn); landings stay blocked above"
  echo "pass out quick proto { tcp udp } to <airtight_boot> port { 53 443 } keep state"
  echo "block drop out log quick all"
}

ensure_pf_main() {
  if ! pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
    pfctl -q -f /etc/pf.conf
  fi
}

pf_on() { local s; s=$(pfctl -si 2>/dev/null || true); [[ $s == *"Status: Enabled"* ]]; }
main_has_anchor() { local r; r=$(pfctl -sr 2>/dev/null || true); [[ $r == *'anchor "com.apple/*"'* ]]; }

# Turn pf on with our own reference token. If pf was switched off behind our back (pfctl -d),
# the old token is dropped and a new one taken, so down still releases what we hold.
pf_enable() {
  if [[ -s $TOKEN_FILE ]] && pf_on; then return 0; fi
  if [[ -s $TOKEN_FILE ]]; then pfctl -q -X "$(cat "$TOKEN_FILE")" 2>/dev/null || true; fi
  pfctl -E 2>&1 | awk '/Token/{print $3}' > "$TOKEN_FILE"
}

sha256_of() { shasum -a 256 < "$1" | awk '{print $1}'; }

# The anchor's rules and the contents of its tables, as pf has them loaded now
live_rules() {
  local t
  pfctl -a "$ANCHOR" -sr 2>/dev/null || true
  for t in $TABLES; do
    echo "table <$t>"
    pfctl -a "$ANCHOR" -t "$t" -T show 2>/dev/null | sed 's/^[[:space:]]*//' | sort || true
  done
}
rules_fp() { live_rules | shasum -a 256 | awk '{print $1}'; }

# Network cards that are up, apart from loopback, the TUNs and Apple's peer-to-peer links. The rules
# name no card (everything but lo0 and utun is blocked by default), so a new card is covered as it
# appears; guard still re-arms when the set changes, to re-assert pf after a network change.
phys_ifaces() {
  local i out=""
  for i in $(ifconfig -lu 2>/dev/null || true); do
    case $i in lo*|utun*|awdl*|llw*|pflog*|gif*|stf*) ;; *) out="$out$i"$'\n' ;; esac
  done
  printf '%s' "$out" | sort | tr '\n' ' ' | sed 's/ $//'
}

# One Airtight command at a time changes the rules (up, refresh, boot, down, guard). A directory is the
# lock (macOS has no flock); a lock left by a process that is gone is taken over.
LOCK_HELD=no
lock_take() {  # seconds to wait → 1 when still busy after that
  local tries=0 pid me mtime
  [[ $LOCK_HELD == yes ]] && return 0
  mkdir -p "$STATE_DIR"
  me=$(exec sh -c 'echo "$PPID"')
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
    if [[ -n $pid ]] && ! kill -0 "$pid" 2>/dev/null; then rm -rf "$LOCK_DIR"; continue; fi
    if [[ -z $pid ]]; then
      mtime=$(stat -f %m "$LOCK_DIR" 2>/dev/null || echo 0)
      if [[ $(( $(date +%s) - mtime )) -gt 10 ]]; then rm -rf "$LOCK_DIR"; continue; fi
    fi
    [[ $tries -lt $(( $1 * 4 )) ]] || return 1
    sleep 0.25; tries=$((tries + 1))
  done
  echo "$me" > "$LOCK_DIR/pid"
  LOCK_HELD=yes
}
lock_drop() { if [[ $LOCK_HELD == yes ]]; then rm -rf "$LOCK_DIR"; LOCK_HELD=no; fi; return 0; }

# Keep what was just loaded, for guard: the rule file and its checksum, the fingerprint, the cards
save_applied() {
  mkdir -p "$STATE_DIR"
  cp "$1" "$RULES_FILE.new" && chmod 600 "$RULES_FILE.new" && mv -f "$RULES_FILE.new" "$RULES_FILE"
  sha256_of "$RULES_FILE" > "$RULES_SUM"
  rules_fp > "$FP_FILE"
  phys_ifaces > "$IFACES_FILE"
  chmod 644 "$RULES_SUM" "$FP_FILE" "$IFACES_FILE"
}

apply_rules() {
  local tmp tl="" tn="" profile="" lan_was=$OPT_LAN busy; tmp=$(mktemp)
  busy="$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"
  if [[ $OPT_TRUSTED_LAN == yes && $OPT_LAN == yes ]]; then
    # Both rule sets now, from the same addresses; guard only ever swaps between these two
    tl=$(mktemp); tn=$(mktemp)
    OPT_LAN=yes; render_rules "$@" > "$tl"
    OPT_LAN=no;  render_rules "$@" > "$tn"
    OPT_LAN=$lan_was
    if ! pfctl -nf "$tl" -a "$ANCHOR" || ! pfctl -nf "$tn" -a "$ANCHOR"; then
      rm -f "$tmp" "$tl" "$tn"; die "$(L "Rule check failed" "规则校验失败")"
    fi
    profile=$(want_profile)
    if [[ $profile == lan ]]; then cp "$tl" "$tmp"; else cp "$tn" "$tmp"; fi
  else
    render_rules "$@" > "$tmp"
    pfctl -nf "$tmp" -a "$ANCHOR" || { rm -f "$tmp"; die "$(L "Rule check failed" "规则校验失败")"; }
  fi
  lock_take 30 || { rm -f "$tmp" ${tl:+"$tl"} ${tn:+"$tn"}; die "$busy"; }
  mkdir -p "$STATE_DIR"
  if [[ -n $profile ]]; then
    cp "$tl" "$VARIANT_LAN.new" && chmod 600 "$VARIANT_LAN.new" && mv -f "$VARIANT_LAN.new" "$VARIANT_LAN"
    cp "$tn" "$VARIANT_NOLAN.new" && chmod 600 "$VARIANT_NOLAN.new" && mv -f "$VARIANT_NOLAN.new" "$VARIANT_NOLAN"
    { echo "lan $(sha256_of "$VARIANT_LAN")"; echo "nolan $(sha256_of "$VARIANT_NOLAN")"; } > "$VARIANT_SUM.new"
    chmod 644 "$VARIANT_SUM.new"; mv -f "$VARIANT_SUM.new" "$VARIANT_SUM"
    rm -f "$tl" "$tn"
  else
    rm -f "$VARIANT_LAN" "$VARIANT_NOLAN" "$VARIANT_SUM" "$PROFILE_FILE"
  fi
  ensure_pf_main
  pfctl -q -a "$ANCHOR" -f "$tmp"
  pf_enable
  save_applied "$tmp"
  if [[ -n $profile ]]; then echo "$profile" > "$PROFILE_FILE"; chmod 644 "$PROFILE_FILE"; fi
  rm -f "$tmp"
  lock_drop
}

# Trusted-LAN mode: load the rule set this network calls for, when it is not the one loaded.
# Only one of the two sets up rendered, and only when its checksum holds. Caller holds the lock.
# Prints the new profile when it switched; returns 1 when it should have switched but could not.
switch_profile() {
  [[ -s $VARIANT_SUM && -s $VARIANT_LAN && -s $VARIANT_NOLAN ]] || return 0
  local want have file sum
  want=$(want_profile); have=$(cat "$PROFILE_FILE" 2>/dev/null || true)
  [[ $want != "$have" ]] || return 0
  if [[ $want == lan ]]; then file=$VARIANT_LAN; else file=$VARIANT_NOLAN; fi
  sum=$(awk -v k="$want" '$1 == k { print $2 }' "$VARIANT_SUM")
  [[ ! -L $file && -n $sum && $(sha256_of "$file") == "$sum" ]] || return 1
  pfctl -q -nf "$file" -a "$ANCHOR" >/dev/null 2>&1 || return 1
  ensure_pf_main >/dev/null 2>&1 || return 1
  pfctl -q -a "$ANCHOR" -f "$file" >/dev/null 2>&1 || return 1
  save_applied "$file" || return 1
  echo "$want" > "$PROFILE_FILE"; chmod 644 "$PROFILE_FILE"
  echo "$want"
}

PASS=()
need_val() { [[ $# -ge 2 ]] || die "$(L "$1 needs a value" "$1 需要一个参数")"; }
parse_flags() {
  local t
  PASS=(); TUN_EXTRA=(); VPN_HOSTS=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes) need_val "$@"; PASS+=("$1" "$2"); shift 2 ;;
      --tun) need_val "$@"
        t=$(tun_spec "$2") || die "$(L "Not an interface name or a network (CIDR): $2" "不是网卡名称或网段（CIDR）：$2")"
        TUN_EXTRA+=("$t"); PASS+=("$1" "$2"); shift 2 ;;
      --any-tun) OPT_ANY_TUN=yes; PASS+=("$1"); shift ;;
      --allow-vpn) need_val "$@"
        [[ $2 =~ $VPN_RE ]] && { is_ip "$2" || [[ $2 =~ $HOST_RE ]]; } || die "$(L "Not a host or address: $2" "不是主机名或地址：$2")"
        [[ $2 != */0 ]] || die "$(L "--allow-vpn $2 would let everything out" "--allow-vpn $2 会放行所有流量")"
        VPN_HOSTS+=("$2"); PASS+=("$1" "$2"); shift 2 ;;
      --trusted-lan) OPT_TRUSTED_LAN=yes; PASS+=("$1"); shift ;;
      --no-lan) OPT_LAN=no; PASS+=("$1"); shift ;;
      --allow-lan-dns) OPT_LAN_DNS=yes; PASS+=("$1"); shift ;;
      --no-core-direct) OPT_CORE=no; PASS+=("$1"); shift ;;
      *) die "$(L "Unknown option: $1" "未知参数：$1")" ;;
    esac
  done
}

load_saved_flags() {
  [[ -r $ARGS_FILE ]] || return 0
  local -a saved=() pol=(); local l
  eval "saved=($(cat "$ARGS_FILE"))"
  while IFS= read -r l; do pol+=("$l"); done < <(policy_flags 2>/dev/null)
  parse_flags ${saved[@]+"${saved[@]}"} ${pol[@]+"${pol[@]}"}
}

# The policy as flags, one per line. Ignored (with a note) unless root owns it and nobody else may write it.
policy_ok() {
  [[ -f $POLICY_FILE && ! -L $POLICY_FILE ]] || return 1
  local st; st=$(stat -f '%u %Lp' "$POLICY_FILE" 2>/dev/null) || return 1
  [[ ${st%% *} == 0 ]] && ! (( (8#${st##* }) & 8#022 ))
}
policy_flags() {
  [[ -e $POLICY_FILE || -L $POLICY_FILE ]] || return 0
  if ! policy_ok; then
    note "$(L "Ignoring $POLICY_FILE: it must be a root-owned file that only root can write" "忽略 ${POLICY_FILE}：它必须属于 root 且只有 root 可写")" >&2
    return 0
  fi
  local line k v x; local -a items
  local re_skip='^[[:space:]]*(#|$)' re_onoff='^(trusted-lan|any-tun)=(on|off)$' re_list='^(allow-vpn|tun)=(.*)$'
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ $re_skip ]] && continue
    if [[ $line =~ $re_onoff ]]; then
      [[ ${BASH_REMATCH[2]} == off ]] || echo "--${BASH_REMATCH[1]}"
    elif [[ $line =~ $re_list ]]; then
      k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
      items=(); read -r -a items <<< "$v"     # split on blanks, no globbing
      for x in ${items[@]+"${items[@]}"}; do echo "--$k"; echo "$x"; done
    else
      note "$(L "Ignoring a policy line: $line" "忽略一行策略：$line")" >&2
    fi
  done < "$POLICY_FILE"
  return 0
}
policy_apply() {
  [[ $1 == yes ]] || return 0
  if [[ -e $STATE_DIR/active ]]; then info "$(L "The kill switch is on: applying it now" "kill switch 已开启：现在应用")"; cmd_refresh
  else info "$(L "The kill switch is off: the policy applies at the next up" "kill switch 未开启：策略在下次 up 时生效")"; fi
}
cmd_policy() {
  # --apply: when the kill switch is on, refresh right away (one prompt in the app, not two)
  local apply=no _p; local -a _rest=()
  for _p in "$@"; do if [[ $_p == --apply ]]; then apply=yes; else _rest+=("$_p"); fi; done
  set -- ${_rest[@]+"${_rest[@]}"}
  case ${1:-} in
    "")
      if [[ -s $POLICY_FILE ]]; then grep -vE '^[[:space:]]*(#|$)' "$POLICY_FILE" || true
      else info "$(L "No policy: up uses only its own options" "没有策略：up 只用它自己的选项")"; fi ;;
    reset) need_root; rm -f "$POLICY_FILE"; info "$(L "Policy cleared" "已清除策略")"; policy_apply "$apply" ;;
    set)
      need_root
      local key=${2:-} val=${3:-} x tmp; local -a items=()
      case $key in trusted-lan|any-tun|allow-vpn|tun) ;; *) die "$(L "Policy keys: $POLICY_KEYS" "可用的键：$POLICY_KEYS")" ;; esac
      [[ $# -le 3 ]] || die "$(L "Give the value in one argument (quote a list)" "值请放在一个参数里（列表请加引号）")"
      read -r -a items <<< "${val//,/ }"; val=${items[*]+"${items[*]}"}    # one space between items, no globbing
      case $key in
        trusted-lan|any-tun) [[ $val == on || $val == off ]] || die "$(L "$key takes on or off" "$key 只能是 on 或 off")" ;;
        allow-vpn) for x in ${items[@]+"${items[@]}"}; do vpn_ok "$x" || die "$(L "Not a host or address: $x" "不是主机名或地址：$x")"; done ;;
        tun) for x in ${items[@]+"${items[@]}"}; do tun_spec "$x" >/dev/null || die "$(L "Not an interface name or a network (CIDR): $x" "不是网卡名称或网段（CIDR）：$x")"; done ;;
      esac
      mkdir -p "$STATE_DIR"
      [[ ! -L $STATE_DIR ]] || die "$(L "$STATE_DIR is a symlink; not writing the policy" "$STATE_DIR 是符号链接，不写入策略")"
      # Only a policy this script would read is carried over: lines from an ignored file are not kept
      if [[ -e $POLICY_FILE || -L $POLICY_FILE ]] && ! policy_ok; then
        note "$(L "Ignoring $POLICY_FILE: it must be a root-owned file that only root can write" "忽略 ${POLICY_FILE}：它必须属于 root 且只有 root 可写")"
      fi
      tmp=$(mktemp "$STATE_DIR/.policy.XXXXXX")
      { if policy_ok; then grep -v "^$key=" "$POLICY_FILE"; fi; [[ -z $val || $val == off ]] || echo "$key=$val"; } > "$tmp" || true
      chown root:wheel "$tmp" 2>/dev/null || true; chmod 644 "$tmp"; mv -f "$tmp" "$POLICY_FILE"
      info "$(L "Policy: $key=${val:-(cleared)}. It takes effect on the next up or refresh." "策略：$key=${val:-（已清除）}，下次 up 或 refresh 时生效")"
      policy_apply "$apply" ;;
    *) die "$(L "Use: policy [set KEY VALUE | reset] [--apply]" "用法：policy [set 键 值 | reset] [--apply]")" ;;
  esac
}

# ------------------------------------------------------------------ commands
cmd_up() {
  need_root
  local -a cli=() pol=(); local l
  cli=("$@")
  while IFS= read -r l; do pol+=("$l"); done < <(policy_flags)
  parse_flags ${cli[@]+"${cli[@]}"} ${pol[@]+"${pol[@]}"}
  [[ ${#pol[@]} -eq 0 ]] || info "$(L "Policy adds: ${pol[*]}" "策略附加：${pol[*]}")"
  local src=no; for l in ${PASS[@]+"${PASS[@]}"}; do [[ $l != --config && $l != --nodes ]] || src=yes; done
  [[ $src == yes ]] || die "$(L "Give at least --config (auto works) or --nodes" "至少提供 --config（可用 auto）或 --nodes")"
  local -a pass=("${PASS[@]}")
  local -a addrs=()
  while IFS= read -r l; do addrs+=("$l"); done < <(collect_nodes "${pass[@]}")
  [[ ${#addrs[@]} -gt 0 ]] || die "$(L "No first-hop node address resolved; refusing to turn on (the proxy itself would be blocked)" "没有解析到任何第一跳节点地址，拒绝启用")"
  load_boot "${pass[@]}"
  mkdir -p "$STATE_DIR"
  printf '%q ' "${cli[@]}" > "$ARGS_FILE"     # the policy is read again at every up, refresh, boot and guard
  printf '%s\n' "${addrs[@]}" > "$NODES_CACHE"
  printf '%s\n' "${BOOTSTRAP_V4[@]}" > "$BOOT_CACHE"
  LAND_ADDRS=(); while IFS= read -r l; do [[ -n $l ]] && LAND_ADDRS+=("$l"); done < <(landing_addrs "${pass[@]}")
  printf '%s\n' ${LAND_ADDRS[@]+"${LAND_ADDRS[@]}"} > "$LAND_CACHE"
  choose_tun "${pass[@]}"
  VPN_ADDRS=()
  if [[ ${#VPN_HOSTS[@]} -gt 0 ]]; then
    local h
    while IFS= read -r l; do [[ -n $l ]] && VPN_ADDRS+=("$l"); done < <(for h in "${VPN_HOSTS[@]}"; do resolve_host "$h"; done | sort -u)
    [[ ${#VPN_ADDRS[@]} -gt 0 ]] || die "$(L "No address resolved for --allow-vpn ${VPN_HOSTS[*]}" "--allow-vpn ${VPN_HOSTS[*]} 没有解析到地址")"
    note "$(L "Another VPN's servers allowed: ${VPN_ADDRS[*]}" "放行另一个 VPN 的服务器：${VPN_ADDRS[*]}")"
  fi
  printf '%s\n' ${VPN_ADDRS[@]+"${VPN_ADDRS[@]}"} > "$VPN_CACHE"
  apply_rules "${addrs[@]}"
  mark_active
  if [[ $OPT_TRUSTED_LAN == yes && $OPT_LAN == yes ]]; then
    if [[ $(cat "$PROFILE_FILE" 2>/dev/null || true) == lan ]]; then
      info "$(L "LAN on this network: open (trusted)" "本网络的局域网：放行（可信）")"
    else
      info "$(L "LAN on this network: closed (not trusted; run trust to mark it)" "本网络的局域网：封锁（未标为可信，可执行 trust）")"
    fi
  fi
  info "$(L "On: ${#addrs[@]} first-hop addresses allowed; LAN DNS $([[ $OPT_LAN_DNS == yes ]] && echo allowed || echo blocked)" "已启用：放行 ${#addrs[@]} 个第一跳地址；局域网 DNS $([[ $OPT_LAN_DNS == yes ]] && echo 放行 || echo 封锁)")"
}

# What the rules let out on utun: the core's own TUN from the configs, unless --any-tun; then any --tun extras.
# Saved for boot, pause and guard, which read no config.
choose_tun() {
  local -a pinned=(); local l x y have
  if [[ $OPT_ANY_TUN != yes ]]; then
    while IFS= read -r l; do [[ -n $l ]] && pinned+=("$l"); done < <(core_tun "$@")
  fi
  if [[ ${#pinned[@]} -gt 0 ]]; then
    TUN_ALLOW=("${pinned[@]}")
    note "$(L "TUN pinned to the core's own: ${TUN_ALLOW[*]#* }" "TUN 已限定为内核自己的：${TUN_ALLOW[*]#* }")"
  else
    TUN_ALLOW=(any)
    [[ $OPT_ANY_TUN == yes ]] || note "$(L "No config turns TUN on, so every utun is let out; pass --tun NAME|CIDR to pin it" "配置中没有开启 tun，放行所有 utun；可用 --tun 名称|网段 限定")"
  fi
  for x in ${TUN_EXTRA[@]+"${TUN_EXTRA[@]}"}; do
    have=no; for y in "${TUN_ALLOW[@]}"; do [[ $y != "$x" ]] || have=yes; done
    [[ $have == yes ]] || TUN_ALLOW+=("$x")
  done
  mkdir -p "$STATE_DIR"
  printf '%s\n' "${TUN_ALLOW[@]}" > "$TUN_CACHE"
}

cmd_refresh() {
  [[ -r $ARGS_FILE ]] || die "$(L "No saved options: run up first" "没有历史参数，请先执行 up")"
  local -a saved; eval "saved=($(cat "$ARGS_FILE"))"
  cmd_up "${saved[@]}"
}

# The saved node, bootstrap and landing lists and the saved options, without any DNS lookup
CACHED_ADDRS=()
load_caches() {
  local l
  load_saved_flags
  if [[ -s $LAND_CACHE ]]; then
    LAND_ADDRS=(); while IFS= read -r l; do [[ -n $l ]] && LAND_ADDRS+=("$l"); done < "$LAND_CACHE"
  fi
  if [[ -s $BOOT_CACHE ]]; then
    BOOTSTRAP_V4=(); while IFS= read -r l; do [[ -n $l ]] && BOOTSTRAP_V4+=("$l"); done < "$BOOT_CACHE"
  fi
  CACHED_ADDRS=(); while IFS= read -r l; do [[ -n $l ]] && CACHED_ADDRS+=("$l"); done < "$NODES_CACHE"
  # What up chose for utun and the other VPN's addresses (no config read, no lookup); a state from before
  # these existed has no cache, and keeps the old rule (every utun)
  TUN_ALLOW=()
  if [[ -s $TUN_CACHE ]]; then
    while IFS= read -r l; do [[ -n $l ]] && tun_entry_ok "$l" && TUN_ALLOW+=("$l"); done < "$TUN_CACHE"
  fi
  [[ ${#TUN_ALLOW[@]} -gt 0 ]] || TUN_ALLOW=(any ${TUN_EXTRA[@]+"${TUN_EXTRA[@]}"})
  VPN_ADDRS=()
  if [[ -s $VPN_CACHE ]]; then
    while IFS= read -r l; do [[ -n $l ]] && is_ip "$l" && VPN_ADDRS+=("$l"); done < "$VPN_CACHE"
  fi
  return 0
}

cmd_boot() {
  need_root
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  load_caches
  apply_rules ${CACHED_ADDRS[@]+"${CACHED_ADDRS[@]}"}
  info "$(L "Boot rules active (${#CACHED_ADDRS[@]} first-hop addresses)" "兜底规则已生效（${#CACHED_ADDRS[@]} 个第一跳地址）")"
}

cmd_down() {
  need_root
  # Down always works: it waits a little for a running guard pass, then goes ahead anyway.
  # The marker goes first, so a guard pass that starts now leaves the rules alone.
  if [[ -d $STATE_DIR ]]; then lock_take 10 || true; fi
  rm -f "$STATE_DIR/active" "$SELFTEST_STATUS"
  pfctl -q -a "$ANCHOR" -F all 2>/dev/null || true
  if [[ -s $TOKEN_FILE ]]; then pfctl -q -X "$(cat "$TOKEN_FILE")" 2>/dev/null || true; fi
  rm -f "$TOKEN_FILE"
  lock_drop
  info "$(L "Off. Your network is back to normal" "已关闭，网络恢复正常")"
}

cmd_pause() {
  need_root
  local secs=${1:-120}
  [[ $secs =~ ^[0-9]+$ ]] || die "$(L "pause needs a number of seconds" "pause 需要秒数")"
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  PAUSE_WAS_ON=no; [[ -e $STATE_DIR/active ]] && PAUSE_WAS_ON=yes
  # restore on every way out; mark it on again only if it was on, so guard watches it again
  trap 'cmd_boot >/dev/null; [[ $PAUSE_WAS_ON == yes ]] && mark_active; lock_drop; info "$(L "Protection restored" "已恢复防护")"' EXIT
  trap 'exit 130' INT TERM
  cmd_down >/dev/null
  info "$(L "Direct traffic allowed for ${secs} seconds: finish the Wi-Fi sign-in. Protection returns when time runs out or on Ctrl-C." "已临时放行 ${secs} 秒：请完成 Wi-Fi 认证。到时或按 Ctrl-C 自动恢复。")"
  sleep "$secs"
}

cmd_status() {
  need_root
  if pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q block; then
    info "$(L "Status: on" "状态：已启用")"; pfctl -a "$ANCHOR" -vsr 2>/dev/null | grep -A1 '^block' || true
  else
    info "$(L "Status: off" "状态：未启用")"
  fi
  if [[ -r $GUARD_STATUS ]]; then info "$(L "Guard: " "守护：")$(cat "$GUARD_STATUS")"; fi
  if [[ -r $SELFTEST_STATUS ]]; then info "$(L "Last automatic leak test: " "最近一次自动实测：")$(cat "$SELFTEST_STATUS")"; fi
  if [[ -r $HELPER_JSON ]]; then
    info "$(L "Helper: on for user " "辅助程序：已为此用户开启 ")$(sed -n 's/.*"user":"\([^"]*\)".*/\1/p' "$HELPER_JSON")"
  fi
  return 0
}

cmd_detect() {
  local found=0 pid name dir file
  echo "== $(L "Running core" "运行中的内核")"
  while read -r pid name; do
    found=1
    IFS=$'\t' read -r dir file < <(core_args "$pid")
    echo "  $name (pid $pid)"; echo "    $(L "Working dir: " "工作目录：")${dir:-?}"; echo "    $(L "Config file: " "配置文件：")${file:-?}"
  done < <(core_processes)
  [[ $found == 1 ]] || echo "  $(L "None found (supported: Clash Verge Rev / Clash Party / FlClash / plain mihomo / sing-box)" "未发现（支持：Clash Verge Rev / Clash Party / FlClash / 裸 mihomo / sing-box）")"
  echo "== $(L "utun adapters (including the system's own; there may be several)" "utun 网卡（含系统自带的 utun，可能有多个）")"
  ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^utun' | sed 's/^/  /' || echo "  $(L "None found" "未发现")"
  echo "== $(L "Configs that --config auto will use" "可用于 --config auto 的配置")"
  auto_configs | sort -u | sed 's/^/  /'
  echo "== $(L "Suggested command" "建议命令")"
  echo "  sudo ${AIRTIGHT_SHOWN:-$0} up --config auto"   # from the app, $0 is a temporary copy: AIRTIGHT_SHOWN names the file it keeps
}

cmd_doctor() {
  local ok=0 warn=0 s lan_dns=""
  pass_() { echo "  [OK]   $*"; ok=$((ok+1)); }
  warn_() { echo "  [WARN] $*"; warn=$((warn+1)); }
  echo "== $(L "macOS leak check" "macOS 防泄漏体检")"
  if [[ -n $(core_processes) ]]; then pass_ "$(L "Proxy core is running" "代理内核正在运行")"; else warn_ "$(L "No proxy core process found" "未发现代理内核进程")"; fi
  if pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q block; then pass_ "$(L "Kill switch is on" "kill switch 已启用")"; else warn_ "$(L "Kill switch is off" "kill switch 未启用")"; fi
  if pfctl -si 2>/dev/null | grep -q 'Status: Enabled'; then pass_ "$(L "pf is enabled" "pf 已开启")"; else warn_ "$(L "pf is disabled (up turns it on)" "pf 未开启（执行 up 时会自动开启）")"; fi
  for s in $(scutil --dns 2>/dev/null | awk '/nameserver\[/{print $3}' | sort -u); do
    [[ $s =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] && lan_dns+="$s "
  done
  if [[ -n $lan_dns ]]; then
    warn_ "$(L "System DNS points at the LAN ($lan_dns): those queries skip the TUN. Airtight blocks them, so lookups will fail. Set a public address (such as 1.1.1.1) in System Settings → Network → Details → DNS, or turn on your client's option to set DNS automatically with TUN" "系统 DNS 指向局域网（${lan_dns}）：这类查询绕过 TUN。Airtight 会封锁它们（解析将失败）——请在「系统设置 → 网络 → 详细信息 → DNS」改为公网地址（如 223.5.5.5），或开启客户端的「TUN 时自动设置 DNS」")"
  else pass_ "$(L "System DNS does not point at the LAN" "系统 DNS 不指向局域网")"; fi
  local v6=""
  while read -r svc; do
    networksetup -getinfo "$svc" 2>/dev/null | grep -q '^IPv6: Automatic' && v6+="$svc "
  done < <(networksetup -listallnetworkservices 2>/dev/null | tail -n +2)
  if [[ -n $v6 ]]; then
    warn_ "$(L "IPv6 is set to Automatic on: $v6. Before the kill switch is on, IPv6 may go direct (with it on, it is blocked). You can set IPv6 to Link-local only in Network settings" "这些网络服务开启了 IPv6 自动配置：${v6}。kill switch 启用前 IPv6 可能直连（启用后会被拦截）；可在网络设置中将 IPv6 设为「仅本地链接」")"
  else pass_ "$(L "IPv6 automatic configuration is off" "IPv6 自动配置已关闭")"; fi
  echo "  [INFO] $(L "Check by hand that iCloud Private Relay is off: it sends Safari traffic out through Apple relays, so the exit differs from your proxy" "请手动确认已关闭 iCloud 专用代理（Private Relay）：它会让 Safari 流量从 Apple 中继出网，出口与代理不一致")"
  local cpid cname cuid
  while read -r cpid cname; do
    cuid=$(ps -o uid= -p "$cpid" 2>/dev/null | tr -d ' ')
    if [[ $cuid == 0 ]]; then
      pass_ "$(L "$cname runs as root, so its direct connections keep working with the kill switch on" "$cname 以 root 运行，kill switch 开启时直连仍可用")"
    elif [[ -n $cuid ]]; then
      warn_ "$(L "$cname runs as uid $cuid, not root: while the kill switch is on, its direct connections (DIRECT rules, such as your own country's sites) are blocked. Use the client's service mode or helper so the core runs as root" "$cname 以 uid $cuid 运行而不是 root：kill switch 开启时，它的直连（DIRECT 规则，例如本国网站）会被拦截。请使用客户端的服务模式或辅助程序，让内核以 root 运行")"
    fi
  done < <(core_processes)
  echo "== $(L "Result: $ok OK, $warn to look at" "结果：$ok 项正常，$warn 项需要注意")"
}

# selftest [--to IP:PORT ...]: with the kill switch on, leave the way a leaking app would (a TCP connection as a normal
# user, bound to the network card, around the TUN) and count what gets out. Changes nothing. Refuses while the switch
# is off, when an attempt would show your real address (AIRTIGHT_SELFTEST_FORCE=1 lets the drills check that the
# attempt itself works). Exit 0: every attempt blocked; 1: something got out; 2: nothing could be tested.
SELFTEST_TO="1.1.1.1:80 1.0.0.1:80"
cmd_selftest() {
  local to=""
  while [[ $# -gt 0 ]]; do
    case $1 in
      --to) [[ ${2:-} =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$ ]] || die "$(L "--to needs IPv4:PORT" "--to 需要 IPv4:端口")"
            to="$to $2"; shift 2 ;;
      *) die "$(L "Unknown option: $1" "未知选项：$1")" ;;
    esac
  done
  [[ -n $to ]] || to=$SELFTEST_TO
  if [[ ! -e $STATE_DIR/active && ${AIRTIGHT_SELFTEST_FORCE:-} != 1 ]]; then
    info "$(L "The kill switch is off: nothing to test (an attempt now would show your real address). Turn it on first" "kill switch 未开启：没有可测的（现在去试会暴露你的真实地址）。请先开启")"
    exit 2
  fi
  # the card the default route leaves by; when a VPN has taken the default route, the physical card's own
  local gw="" dev=""
  read -r gw dev < <(route -n get default 2>/dev/null | awk '/^ *gateway:/ { g = $2 } /^ *interface:/ { d = $2 } END { print g, d }') || true
  if [[ -z $dev || $dev == utun* || $dev == ipsec* || $dev == ppp* ]]; then
    dev=""
    read -r gw dev < <(netstat -rn -f inet 2>/dev/null | awk '$1 == "default" {
        n = ""; for (i = NF; i > 2; i--) if ($i ~ /^[a-z]+[0-9]+$/) { n = $i; break }
        if (n != "" && n !~ /^(utun|ipsec|ppp|lo)/) { print $2, n; exit } }') || true
  fi
  [[ -n $dev ]] || { info "$(L "No IPv4 default route on a network card: nothing to test" "网卡上没有 IPv4 默认路由：没有可测的")"; exit 2; }
  # what pf lets out on purpose: the anchor's rules and every address in its tables
  local allowed tb
  allowed=$(pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
  for tb in $TABLES; do allowed="$allowed
$(pfctl -a "$ANCHOR" -t "$tb" -T show 2>/dev/null || true)"; done
  echo "== $(L "Leak self-test: TCP as a normal user, straight out of ${dev}, around the TUN" "防泄漏实测：以普通用户身份，TCP 绕开 TUN，直接从 ${dev} 出去")"
  local t out=0 shut=0
  for t in $to; do
    if grep -qwF "${t%:*}" <<<"$allowed"; then
      echo "  [SKIP] $t $(L "is let out on purpose (a proxy node or bootstrap DNS); give another with --to" "是有意放行的地址（代理节点或引导 DNS），请用 --to 换一个")"; continue
    fi
    if sudo -n -u nobody /usr/bin/nc -z -G 3 -w 4 -b "$dev" "${t%:*}" "${t##*:}" >/dev/null 2>&1; then
      echo "  [LEAK] $t $(L "answered: this way out is open" "有回应：这条路是通的")"; out=$((out+1))
    else
      echo "  [OK]   $t $(L "blocked" "已拦截")"; shut=$((shut+1))
    fi
  done
  echo "== $(L "Result: $shut blocked, $out got out" "结果：${shut} 次被拦截，${out} 次出去了")"
  [[ $out -eq 0 && $shut -gt 0 ]] && return 0
  [[ $out -gt 0 ]] && exit 1
  exit 2
}

cmd_install() {
  need_root
  [[ -r $NODES_CACHE ]] || die "$(L "Run up once first" "请先执行一次 up")"
  install -m 0755 "$0" /usr/local/sbin/airtight
  cat > "$PLIST" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.airtight.killswitch</string>
  <key>ProgramArguments</key><array><string>/usr/local/sbin/airtight</string><string>boot</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
  launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load -w "$PLIST"
  info "$(L "LaunchDaemon installed: non-utun egress is blocked from boot" "已安装 LaunchDaemon：开机即阻断非 utun 出站")"
}

cmd_uninstall() {
  need_root
  launchctl bootout system "$PLIST" 2>/dev/null || launchctl unload -w "$PLIST" 2>/dev/null || true
  rm -f "$PLIST" /usr/local/sbin/airtight
  info "$(L "Removed (if rules are still active, run down)" "已卸载（当前规则如仍在，请执行 down）")"
}

# ------------------------------------------------------------------ guard
# Status for the app: one JSON object, world-readable, replaced atomically
guard_status() {  # ok action detail
  local tmp d
  mkdir -p "$STATE_DIR" 2>/dev/null || return 0
  d=$(printf '%s' "$3" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n\r\t' '   ')
  tmp=$(mktemp "$STATE_DIR/.guard.XXXXXX" 2>/dev/null) || return 0
  if printf '{"time":"%s","ok":%s,"action":"%s","detail":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$d" > "$tmp" &&
     chmod 644 "$tmp" && mv -f "$tmp" "$GUARD_STATUS"; then return 0; fi
  rm -f "$tmp"; return 0
}

# Load the last applied rule set again from saved state only: no DNS lookup, no new address.
# First the saved rule file (when its checksum holds), else the same rules rendered from the caches.
rearm_saved() {
  local tmp p=""
  if [[ -s $RULES_FILE && -s $RULES_SUM && ! -L $RULES_FILE && $(sha256_of "$RULES_FILE") == "$(cat "$RULES_SUM")" ]]; then
    pfctl -q -nf "$RULES_FILE" -a "$ANCHOR" || return 1
    ensure_pf_main || return 1
    pfctl -q -a "$ANCHOR" -f "$RULES_FILE" || return 1
  elif [[ -s $NODES_CACHE ]]; then
    load_caches || return 1
    # trusted-LAN mode: the rule set this network calls for
    if [[ $OPT_TRUSTED_LAN == yes && $OPT_LAN == yes ]]; then p=$(want_profile); [[ $p == lan ]] || OPT_LAN=no; fi
    tmp=$(mktemp) || return 1
    render_rules ${CACHED_ADDRS[@]+"${CACHED_ADDRS[@]}"} > "$tmp"
    if ! pfctl -q -nf "$tmp" -a "$ANCHOR" || ! ensure_pf_main || ! pfctl -q -a "$ANCHOR" -f "$tmp"; then rm -f "$tmp"; return 1; fi
    cp "$tmp" "$RULES_FILE.new" && chmod 600 "$RULES_FILE.new" && mv -f "$RULES_FILE.new" "$RULES_FILE" &&
      sha256_of "$RULES_FILE" > "$RULES_SUM"
    if [[ -n $p ]]; then echo "$p" > "$PROFILE_FILE"; chmod 644 "$PROFILE_FILE"; fi
    rm -f "$tmp"
  else
    return 1
  fi
  pf_enable || return 1
}

# One guard pass. It never turns protection on by itself: without the active marker it touches nothing.
guard_pass() {
  local reasons="" saved live why="" nrc=0
  if [[ ! -e $STATE_DIR/active ]]; then
    guard_status true none off; info "$(L "Guard: protection is off, nothing to do" "守护：防护未开启，不做任何事")"; return 0
  fi
  if ! lock_take 5; then
    guard_status true none busy
    info "$(L "Guard: another Airtight command is changing the rules; checking again later" "守护：另一个 Airtight 命令正在修改规则，稍后再查")"; return 0
  fi
  if [[ ! -e $STATE_DIR/active ]]; then   # down ran while we waited
    lock_drop; guard_status true none off; info "$(L "Guard: protection is off, nothing to do" "守护：防护未开启，不做任何事")"; return 0
  fi
  saved=$(cat "$FP_FILE" 2>/dev/null || true)
  live=$(rules_fp)
  if [[ -z $(pfctl -a "$ANCHOR" -sr 2>/dev/null || true) ]]; then reasons="rules missing; "
  elif [[ -z $saved ]]; then reasons="no saved fingerprint; "
  elif [[ $live != "$saved" ]]; then reasons="rules changed; "; fi
  pf_on || reasons="${reasons}pf disabled; "
  main_has_anchor || reasons="${reasons}anchor not evaluated; "
  [[ $(phys_ifaces) == "$(cat "$IFACES_FILE" 2>/dev/null || true)" ]] || reasons="${reasons}interfaces changed; "
  reasons=${reasons%; }
  if [[ -z $reasons ]]; then
    net_switch || nrc=$?
    [[ $nrc -eq 1 ]] || { lock_drop; return $((nrc / 2)); }
    lock_drop; guard_status true none intact; info "$(L "Guard: rules intact" "守护：规则完好")"; return 0
  fi
  if ! rearm_saved; then
    why="the saved rules could not be loaded"
  else
    if [[ -z $saved ]]; then saved=$(rules_fp); printf '%s\n' "$saved" > "$FP_FILE"; chmod 644 "$FP_FILE"; fi
    live=$(rules_fp)
    if [[ $live != "$saved" ]]; then
      # a widened table that the reload did not put back: empty the tables (tighter), then load again
      pfctl -q -a "$ANCHOR" -F Tables 2>/dev/null || true
      rearm_saved || true
      live=$(rules_fp)
    fi
    [[ $live == "$saved" ]] || why="rules still differ after the reload"
    pf_on || why="${why:+$why; }pf is still disabled"
    main_has_anchor || why="${why:+$why; }the anchor is still not evaluated"
  fi
  if [[ -z $why ]]; then
    phys_ifaces > "$IFACES_FILE"; chmod 644 "$IFACES_FILE"
    net_switch || nrc=$?
    [[ $nrc -eq 1 ]] || { lock_drop; return $((nrc / 2)); }
    lock_drop
    guard_status true rearmed "$reasons"
    info "$(L "Guard: re-armed from the saved rules ($reasons)" "守护：已用保存的规则重新加固（${reasons}）")"
    return 0
  fi
  lock_drop
  guard_status false failed "$reasons: $why"
  note "$(L "Guard: could not re-arm ($reasons: $why)" "守护：重新加固失败（${reasons}：${why}）")"
  return 1
}

# Trusted-LAN mode, in a guard pass that holds the lock: swap to the other rule set when the network changed.
# 0 when it swapped (and said so), 1 when there was nothing to do, 2 when it should have but could not.
net_switch() {
  local sw rc=0
  [[ -s $VARIANT_SUM ]] || return 1
  sw=$(switch_profile) || rc=$?
  if [[ $rc -ne 0 ]]; then
    guard_status false failed "network changed: the rules for it could not be loaded"
    note "$(L "Guard: the network changed, but its rules could not be loaded; the previous rules stay" "守护：网络已变化，但对应规则无法加载，保留原规则")"
    return 2
  fi
  [[ -n $sw ]] || return 1
  if [[ $sw == lan ]]; then
    guard_status true switched "network changed: LAN on (trusted network)"
    info "$(L "Guard: network changed, LAN open (trusted network)" "守护：网络已变化，局域网放行（可信网络）")"
  else
    guard_status true switched "network changed: LAN off"
    info "$(L "Guard: network changed, LAN closed (not a trusted network)" "守护：网络已变化，局域网封锁（非可信网络）")"
  fi
  return 0
}

# A cheap look at what guard checks: rules and tables, pf on, the anchor hooked in, cards, default route,
# and in trusted-LAN mode the network (its gateway's MAC) and the trusted list
quick_fp() {
  {
    live_rules
    pf_on && echo enabled
    main_has_anchor && echo anchored
    phys_ifaces
    route -n get default 2>/dev/null | awk '/interface:/{print $2}' || true
    [[ -e $STATE_DIR/active ]] && echo active
    [[ -s $VARIANT_SUM ]] && { current_net; cat "$NET_TRUST" 2>/dev/null; }
    cat "$FP_FILE" 2>/dev/null || true
  } | shasum -a 256 | awk '{print $1}'
}

# Every 5 s the cheap look; a full pass when it changes, and at least every 30 s. No error ends it.
# What a leak test after a change depends on: the default route and the IPv4 addresses of the cards
net_fp() {
  { route -n get default 2>/dev/null | awk '/gateway:|interface:/'; ifconfig -a inet 2>/dev/null | awk '/inet / {print $2}'; } |
    shasum -a 256 | awk '{print $1}'
}

# After a network change, a wake or a re-arm (why): the leak test, run quietly, its count kept in selftest.json for the app.
# Only with the switch on and not paused, so it can never show the real address; it changes nothing.
guard_selftest() {
  [[ -e $STATE_DIR/active ]] || return 0   # pause runs down, so a pause has no marker
  local res shut out tmp
  local -a to=(); local t
  for t in ${AIRTIGHT_GUARD_SELFTEST_TO:-}; do to+=(--to "$t"); done   # drills only: the service never sets it
  res=$( (AT_LANG=en; cmd_selftest ${to[@]+"${to[@]}"}) 2>/dev/null | sed -n 's/^== Result: \([0-9]*\) blocked, \([0-9]*\) got out$/\1 \2/p') || true   # a leak makes selftest exit 1: keep its count, not the exit
  [[ -n $res ]] || return 0
  read -r shut out <<<"$res"
  [[ $shut -gt 0 || $out -gt 0 ]] || return 0   # nothing tested: every target let out on purpose, or no route yet
  tmp=$(mktemp "$STATE_DIR/.selftest.XXXXXX" 2>/dev/null) || return 0
  if printf '{"time":"%s","why":"%s","blocked":%d,"out":%d}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$shut" "$out" > "$tmp" &&
     chmod 644 "$tmp" && mv -f "$tmp" "$SELFTEST_STATUS"; then :; else rm -f "$tmp"; fi
  if [[ $out -gt 0 ]]; then
    note "$(L "Guard: the leak test (after: $1) found $out way(s) out around the TUN. Run selftest to see them" "守护：实测（起因：${1}）发现 ${out} 条绕开 TUN 的出路，运行 selftest 查看")"
  else
    info "$(L "Guard: leak test (after: $1): $shut blocked, 0 got out" "守护：实测（起因：${1}）：${shut} 次被拦截，0 次出去")"
  fi
}

# A network change or a wake (the wall clock jumps past the tick) also brings a leak test, once things settle.
guard_loop() {
  local last="" cur now last_full=0 net last_net="" last_wall=0 due=0 why="" st_pid="" tick=${AIRTIGHT_GUARD_TICK:-5}
  info "$(L "Guard: watching (a look every 5 s, a full check at least every 30 s)" "守护：开始监视（每 5 秒查看一次，至少每 30 秒完整检查一次）")"
  while :; do
    cur=$(quick_fp 2>/dev/null) || cur=error
    now=$(date +%s) || now=0
    if [[ $cur != "$last" || $((now - last_full)) -ge 30 || $now -lt $last_full ]]; then
      ( trap lock_drop EXIT; guard_pass ) || true
      last_full=$(date +%s) || last_full=0
      last=$(quick_fp 2>/dev/null) || last=error
      # rules put back, or swapped for a new network: test that they hold
      case $(cat "$GUARD_STATUS" 2>/dev/null) in
        *'"action":"rearmed"'*) why=rearm; due=$((now + tick)) ;;
        *'"action":"switched"'*) why=network; due=$((now + tick)) ;;
      esac
    fi
    net=$(net_fp) || net=""
    if [[ -n $last_net && $net != "$last_net" ]]; then why=network; due=$((now + tick)); fi
    if [[ $last_wall -gt 0 && $((now - last_wall)) -gt $((tick + 30)) ]]; then why=wake; due=$((now + tick)); fi
    last_net=$net; last_wall=$now
    # in the background, so the guard keeps watching while the probes wait; one at a time
    if [[ $due -gt 0 && $now -ge $due ]] && { [[ -z $st_pid ]] || ! kill -0 "$st_pid" 2>/dev/null; }; then
      due=0; ( guard_selftest "$why" ) & st_pid=$!
    fi
    sleep "$tick" || true
  done
}

cmd_guard() {
  need_root
  case ${1:-} in
    "") if guard_pass; then return 0; else exit 1; fi ;;
    --loop) [[ $# -eq 1 ]] || die "$(L "Unknown option: $2" "未知参数：$2")"; guard_loop ;;
    *) die "$(L "Unknown option: $1" "未知参数：$1")" ;;
  esac
}

# Every folder from the file up to / is root-owned, not a symlink and not writable by group or others
root_path_ok() {
  local p=$1 st
  while :; do
    [[ ! -L $p ]] || return 1
    st=$(stat -f '%u %Lp' "$p" 2>/dev/null) || return 1
    [[ ${st%% *} == 0 ]] || return 1
    if (( (8#${st##* }) & 8#022 )); then return 1; fi
    [[ $p != / ]] || return 0
    p=$(dirname "$p")
  done
}

# The copy that guard and the helper run: root:wheel 755, byte for byte this script
install_copy() {
  local src=$0 want tmp
  [[ -f $src && -r $src ]] || die "$(L "Cannot read this script ($src) to install it" "无法读取本脚本（${src}），无法安装")"
  want=$(sha256_of "$src")
  mkdir -p "$COPY_DIR"
  [[ ! -L $STATE_DIR && ! -L $COPY_DIR ]] || die "$(L "$COPY_DIR or the folder above it is a symlink; not installing" "$COPY_DIR 或其上级是符号链接，不安装")"
  chown root:wheel "$STATE_DIR" "$COPY_DIR"; chmod 755 "$STATE_DIR" "$COPY_DIR"
  if [[ -L $COPY || ! -f $COPY ]] || [[ $(sha256_of "$COPY") != "$want" ]]; then
    tmp=$(mktemp "$COPY_DIR/.airtight.XXXXXX")
    cat "$src" > "$tmp"
    chown root:wheel "$tmp"; chmod 755 "$tmp"
    mv -f "$tmp" "$COPY"      # a new file: a guard still running the old copy reads on undisturbed
  fi
  chown root:wheel "$COPY"; chmod 755 "$COPY"
  [[ $(sha256_of "$COPY") == "$want" ]] || { rm -f "$COPY"; die "$(L "The installed copy differs from this script; removed it" "已安装的副本与本脚本不一致，已删除")"; }
  root_path_ok "$COPY" || die "$(L "A folder above $COPY is not root-owned or is writable by others; not using it" "$COPY 的某个上级目录不属于 root 或可被他人写入，不使用")"
}
guard_installed()  { [[ -e $GUARD_PLIST ]]; }
helper_installed() { [[ -e $SUDOERS_FILE || -e $HELPER_JSON ]]; }
remove_copy() { rm -f "$COPY"; rmdir "$COPY_DIR" 2>/dev/null || true; }

cmd_guard_install() {
  need_root
  install_copy
  rm -f "$GUARD_STATUS"
  local tmp n=0
  tmp=$(mktemp "/Library/LaunchDaemons/.$GUARD_LABEL.XXXXXX")
  cat > "$tmp" <<PLIST_END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$GUARD_LABEL</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>$COPY</string><string>guard</string><string>--loop</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
</dict></plist>
PLIST_END
  chown root:wheel "$tmp"; chmod 644 "$tmp"; mv -f "$tmp" "$GUARD_PLIST"
  # installing again restarts it, on the (possibly new) copy
  launchctl bootout "system/$GUARD_LABEL" 2>/dev/null || true
  until launchctl bootstrap system "$GUARD_PLIST" 2>/dev/null; do
    n=$((n + 1))
    if [[ $n -ge 5 ]]; then launchctl load -w "$GUARD_PLIST" 2>/dev/null || true; break; fi
    sleep 1
  done
  launchctl print "system/$GUARD_LABEL" >/dev/null 2>&1 || die "$(L "The guard LaunchDaemon did not load" "守护 LaunchDaemon 未能加载")"
  info "$(L "Guard installed: $GUARD_LABEL looks at the rules every 5 s and re-arms them from the saved set. It never turns protection on by itself" "已安装守护：$GUARD_LABEL 每 5 秒检查规则，被改动时用保存的规则重新加固；它不会自行开启防护")"
}

cmd_guard_uninstall() {
  need_root
  launchctl bootout "system/$GUARD_LABEL" 2>/dev/null || launchctl unload -w "$GUARD_PLIST" 2>/dev/null || true
  rm -f "$GUARD_PLIST" "$GUARD_STATUS" "$SELFTEST_STATUS"
  helper_installed || remove_copy
  info "$(L "Guard removed" "已卸载守护")"
}

# A word for sudoers: backslashes, spaces and sudoers' separators escaped with a backslash
sudoers_word() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/\([ ,:=]\)/\\\1/g'; }

cmd_helper_install() {
  need_root
  local user="" uid c a line tmp
  while [[ $# -gt 0 ]]; do
    case $1 in
      --user) need_val "$@"; user=$2; shift 2 ;;
      *) die "$(L "Unknown option: $1" "未知参数：$1")" ;;
    esac
  done
  [[ -n $user ]] || die "$(L "helper-install needs --user NAME" "helper-install 需要 --user NAME")"
  # a plain short user name, so no sudoers keyword (ALL), group (%), uid (#) or alias can slip in
  [[ $user =~ ^[a-z_][a-z0-9_.-]{0,31}$ ]] || die "$(L "Not a plain user name: $user" "不是普通的用户名：$user")"
  uid=$(id -u "$user" 2>/dev/null) || die "$(L "No such user: $user" "没有这个用户：$user")"
  [[ $uid != 0 ]] || die "$(L "The helper is for a normal user, not root" "辅助程序只给普通用户，不给 root")"
  grep -Eq '^[#@]includedir[[:space:]]+(/private)?/etc/sudoers\.d/?[[:space:]]*$' /etc/sudoers ||
    die "$(L "/etc/sudoers does not read /etc/sudoers.d; leaving it alone" "/etc/sudoers 没有包含 /etc/sudoers.d，不做改动")"
  install_copy
  c=$(sudoers_word "$COPY")
  line=""
  for a in "${HELPER_CMDS[@]}"; do line="${line:+$line, }$c $a"; done
  mkdir -p /etc/sudoers.d
  tmp=$(mktemp /etc/sudoers.d/.airtight.XXXXXX)   # a name with a dot: sudo skips it until it is renamed
  {
    echo "# Airtight helper (airtight.sh helper-install): $user may run exactly these commands as root"
    echo "# without a password, with no other arguments. Remove with: sudo airtight.sh helper-uninstall"
    echo "$user ALL = (root) NOPASSWD: $line"
  } > "$tmp"
  chown root:wheel "$tmp"; chmod 440 "$tmp"
  visudo -cf "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; die "$(L "visudo rejected the helper's sudoers file; nothing changed" "visudo 拒绝了辅助程序的 sudoers 文件，未做改动")"; }
  mv -f "$tmp" "$SUDOERS_FILE"
  visudo -c >/dev/null 2>&1 || { rm -f "$SUDOERS_FILE"; die "$(L "sudo's configuration did not check out with the helper in it; removed it" "加入辅助程序后 sudo 配置校验失败，已移除")"; }
  tmp=$(mktemp "$STATE_DIR/.helper.XXXXXX")
  printf '{"user":"%s","uid":%s,"copy":"%s","sha256":"%s","sudoers":"%s","time":"%s"}\n' \
    "$user" "$uid" "$COPY" "$(sha256_of "$COPY")" "$SUDOERS_FILE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp"
  chmod 644 "$tmp"; mv -f "$tmp" "$HELPER_JSON"
  info "$(L "Helper on: $user may run, without a password, sudo \"$COPY\" with exactly one of:" "辅助程序已开启：$user 可免密码执行 sudo \"$COPY\"，参数只能是以下之一：")"
  for a in "${HELPER_CMDS[@]}"; do echo "    $a"; done
}

cmd_helper_uninstall() {
  need_root
  rm -f "$SUDOERS_FILE" "$HELPER_JSON"
  guard_installed || remove_copy
  info "$(L "Helper removed" "已卸载辅助程序")"
}

# Trusted networks: a network is its default gateway's MAC address. Only --trusted-lan reads this list.
cmd_trust() {
  need_root
  local mac label="${*:-}"
  mac=$(current_net)
  [[ -n $mac ]] || die "$(L "Cannot tell this network (no default gateway with a known MAC address)" "无法识别当前网络（没有默认网关或其 MAC 地址）")"
  label=$(printf '%s' "$label" | tr -d '\000-\037'); label=${label:0:40}
  mkdir -p "$STATE_DIR"
  lock_take 30 || die "$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"
  { if [[ -r $NET_TRUST ]]; then awk -v m="$mac" '$1 != m' "$NET_TRUST"; fi; echo "$mac${label:+ $label}"; } > "$NET_TRUST.new"
  chmod 644 "$NET_TRUST.new"; mv -f "$NET_TRUST.new" "$NET_TRUST"
  trust_apply
  info "$(L "Trusted: $mac${label:+ ($label)}" "已标为可信：$mac${label:+（${label}）}")"
}
cmd_untrust() {
  need_root
  local mac=${1:-}
  [[ -r $NET_TRUST ]] || { info "$(L "No trusted networks" "没有可信网络")"; return 0; }
  if [[ $mac != --all ]]; then
    [[ -n $mac ]] || mac=$(current_net)
    mac=$(norm_mac "$mac") || die "$(L "Give a MAC address, or --all" "请提供 MAC 地址，或 --all")"
  fi
  lock_take 30 || die "$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"
  if [[ $mac == --all ]]; then : > "$NET_TRUST.new"
  else awk -v m="$mac" '$1 != m' "$NET_TRUST" > "$NET_TRUST.new"; fi
  chmod 644 "$NET_TRUST.new"; mv -f "$NET_TRUST.new" "$NET_TRUST"
  trust_apply
  info "$(L "Removed" "已移除")"
}
# With protection on in trusted-LAN mode, load the rule set the list now calls for. Caller holds the lock.
trust_apply() {
  if [[ -e $STATE_DIR/active && -s $VARIANT_SUM ]] && command -v pfctl >/dev/null; then
    switch_profile >/dev/null || note "$(L "The rules for this network could not be loaded; the previous rules stay" "当前网络对应的规则无法加载，保留原规则")"
  fi
  lock_drop
}
cmd_networks() {
  local mac t=""; mac=$(current_net)
  if net_trusted; then t=yes; fi
  info "$(L "This network: ${mac:-unknown}${t:+ (trusted)}" "当前网络：${mac:-未知}${t:+（可信）}")"
  if [[ -s $NET_TRUST ]]; then cat "$NET_TRUST"; else info "$(L "No trusted networks" "没有可信网络")"; fi
  if [[ -s $PROFILE_FILE ]]; then info "$(L "LAN now: " "局域网当前：")$(cat "$PROFILE_FILE")"; fi
  return 0
}

# The rules for the given addresses and flags, without root, configs or lookups: utun is "any" plus any
# --tun, and --allow-vpn takes literal addresses only
cmd_render() {
  local -a flags=() addrs=(); local a h
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes|--tun|--allow-vpn) flags+=("$1"); [[ $# -lt 2 ]] || flags+=("$2"); shift; [[ $# -eq 0 ]] || shift ;;
      --*) flags+=("$1"); shift ;;
      *) addrs+=("$1"); shift ;;
    esac
  done
  parse_flags ${flags[@]+"${flags[@]}"}
  TUN_ALLOW=(any ${TUN_EXTRA[@]+"${TUN_EXTRA[@]}"})
  VPN_ADDRS=(); for h in ${VPN_HOSTS[@]+"${VPN_HOSTS[@]}"}; do if is_ip "$h"; then VPN_ADDRS+=("$h"); fi; done
  render_rules ${addrs[@]+"${addrs[@]}"}
}

trap lock_drop EXIT
case ${1:-} in
  up)        shift; cmd_up "$@" ;;
  refresh)   cmd_refresh ;;
  boot)      cmd_boot ;;
  down)      cmd_down ;;
  pause)     shift; cmd_pause "${1:-120}" ;;
  status)    cmd_status ;;
  detect)    cmd_detect ;;
  doctor)    cmd_doctor ;;
  selftest)  shift; cmd_selftest "$@" ;;
  install)   cmd_install ;;
  uninstall) cmd_uninstall ;;
  guard)     shift; cmd_guard "$@" ;;
  guard-install)    cmd_guard_install ;;
  guard-uninstall)  cmd_guard_uninstall ;;
  helper-install)   shift; cmd_helper_install "$@" ;;
  helper-uninstall) cmd_helper_uninstall ;;
  trust)     shift; cmd_trust "$@" ;;
  untrust)   shift; cmd_untrust "${1:-}" ;;
  networks)  cmd_networks ;;
  policy)    shift; cmd_policy "$@" ;;
  core-tun)  shift; core_tun "$@" ;;                             # preview: what up will let out on utun
  landings)  shift; landing_addrs "$@" ;;
  boot-dns)  shift; load_boot "$@"; printf '%s\n' "${BOOTSTRAP_V4[@]}" ;;
  nodes)     shift; collect_nodes "$@" ;;
  render)    shift; cmd_render "$@" ;;                          # debug: print the rules only
  *) usage; exit 1 ;;
esac
