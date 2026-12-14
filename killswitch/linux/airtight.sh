#!/bin/bash
# ==============================================================================
# Airtight kill switch for Linux (nftables)
#
# Only LAN, first-hop proxy nodes and bootstrap DNS may leave through the physical
# network cards; everything else must go through the TUN. If the proxy dies, the TUN
# goes with it and nothing gets out. OUTPUT covers this machine, FORWARD covers Docker,
# VMs and hotspot sharing.
#
# Usage:
#   sudo ./airtight.sh detect                  find the running core, its config and the TUN
#   sudo ./airtight.sh doctor                  check this machine for system-level leak paths
#   sudo ./airtight.sh selftest [--to IP:PORT] with the switch on, try to leave around the TUN and count what gets out
#   sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
#   sudo ./airtight.sh up --config FILE [--config FILE ...] [--nodes nodes.txt]
#        options: --tun NAME  --no-lan  --allow-lan-dns  --no-forward  --no-core-direct
#   sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
#   sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
#   sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
#   sudo ./airtight.sh refresh | down | status
#   sudo ./airtight.sh install | uninstall     protect from boot with systemd
#   sudo ./airtight.sh guard [--loop]          check the rules (once, or all the time) and re-arm them from the saved set
#   sudo ./airtight.sh guard-install | guard-uninstall      a systemd service that runs guard --loop
#   sudo ./airtight.sh helper-install --user NAME | helper-uninstall
#
# Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
# ==============================================================================
set -euo pipefail
# A fixed PATH: under sudo (the helper) the caller's PATH must not pick the tools this script runs as root
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH

TABLE="airtight"
STATE_DIR="${AIRTIGHT_STATE_DIR:-/etc/airtight}"   # overridable for tests
ARGS_FILE="$STATE_DIR/linux.args"

# A world-readable marker, so the desktop app can show on/off without administrator rights
mark_active() { mkdir -p "$STATE_DIR"; chmod 755 "$STATE_DIR" 2>/dev/null || true; date -u +%Y-%m-%dT%H:%M:%SZ > "$STATE_DIR/active"; chmod 644 "$STATE_DIR/active"; }
NODES_CACHE="$STATE_DIR/nodes.resolved"
BOOT_CACHE="$STATE_DIR/boot.resolved"
MARKS_CACHE="$STATE_DIR/marks"
LAND_CACHE="$STATE_DIR/landings.resolved"
LAND_ADDRS=()
# The TUN names the rules accept (pinned to the core's own TUN at up), another VPN's servers (--allow-vpn)
TUN_CACHE="$STATE_DIR/tun.names"
VPN_CACHE="$STATE_DIR/vpn.resolved"
VPN_ADDRS=()
# Trusted networks (--trusted-lan): the LAN is open only on a network whose gateway is in this list.
# Up renders both rule sets; guard swaps between them when the network changes, never anything else.
NET_TRUST="$STATE_DIR/trusted-networks"
VARIANT_LAN="$STATE_DIR/rules-lan.nft"
VARIANT_NOLAN="$STATE_DIR/rules-nolan.nft"
VARIANT_SUM="$STATE_DIR/variants.sha256"
PROFILE_FILE="$STATE_DIR/profile"
# Policy: options that every up adds to its own (set with "policy set"; root-owned, read only when not writable
# by anyone else). It lets the desktop app and the helper's fixed "up --config auto" use them.
POLICY_FILE="$STATE_DIR/policy"
POLICY_KEYS="trusted-lan any-tun allow-vpn tun"
UNIT="/etc/systemd/system/airtight-killswitch.service"
# The last rule set that was applied, kept for guard: the file, its checksum and the fingerprint of the loaded table
RULES_FILE="$STATE_DIR/rules.nft"
RULES_SUM="$STATE_DIR/rules.sha256"
FP_FILE="$STATE_DIR/rules.fp"
PAUSED_FILE="$STATE_DIR/paused"
LOCK_FILE="$STATE_DIR/.lock"
GUARD_STATUS="$STATE_DIR/guard.json"
# The last leak test guard ran by itself (after a network change or a wake)
SELFTEST_STATUS="$STATE_DIR/selftest.json"
GUARD_UNIT="/etc/systemd/system/airtight-guard.service"
# The installed copy that the boot service, guard and the helper run. Whichever is removed last removes it.
COPY="/usr/local/sbin/airtight"
SUDOERS_FILE="/etc/sudoers.d/airtight"
HELPER_JSON="$STATE_DIR/helper.json"
HELPER_CMDS=("up --config auto" "up --config auto --no-core-direct" "down" "pause 120" "refresh" "status" "guard" "trust" "untrust")

# Chinese DoH used to resolve node domains (matches proxy-server-nameserver in the generated configs)
BOOTSTRAP_V4=(223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29)
# Any TUN a mihomo-family client may name. Used only when the core's own TUN cannot be told (--any-tun, or no
# tun section in the config); otherwise up pins the rules to that one interface, so another VPN's or a stray
# tun* card is not let out.
TUN_ANY=("Meta" "Mihomo" "mihomo" "tun*" "utun*" "clash*" "sing-box*")
TUN_NAMES=("${TUN_ANY[@]}")
TUN_EXTRA=() VPN_HOSTS=()
LAN_V4=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255/32)
LAN_V6=(fe80::/10 fc00::/7 ff00::/8)
# Common mihomo-family core process names (Clash Verge Rev / Clash Party / FlClash / plain mihomo …)
CORE_RE='^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore|FlClashCor|sing-box)$'

OPT_LAN=yes OPT_LAN_DNS=no OPT_FORWARD=yes OPT_CORE=yes OPT_ANY_TUN=no OPT_TRUSTED_LAN=no
# Marks on the proxy core's own sockets (mihomo routing-mark; 0x2024 is sing-tun's auto-redirect output mark).
# Only privileged processes can set a mark, so ordinary apps cannot use it to get around the kill switch.
CORE_MARKS=(6666 0x2024)

# Language: English by default, Chinese when AIRTIGHT_LANG or the locale starts with "zh".
# Under sudo, pass it through: sudo AIRTIGHT_LANG=zh ./airtight.sh ...
case "${AIRTIGHT_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in zh*|ZH*) AT_LANG=zh ;; *) AT_LANG=en ;; esac
L() { if [[ $AT_LANG == zh ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
usage() {
  if [[ $AT_LANG == zh ]]; then cat <<'EOF'
Airtight kill switch · Linux（nftables）

模型：物理网卡出站白名单。只有「局域网 / 第一跳节点 / 引导 DNS」可以直接从物理网卡出去，
其余一切必须经过 TUN。代理进程一旦被杀，TUN 消失 → 全部断网，而不是直连。
OUTPUT 链管本机，FORWARD 链管 Docker / 虚拟机 / 热点共享出去的流量。

用法：
  sudo ./airtight.sh detect                  识别正在运行的客户端/内核、配置文件、TUN 网卡
  sudo ./airtight.sh doctor                  检查本机的系统级泄漏隐患
  sudo ./airtight.sh selftest [--to IP:端口]  开启后绕开 TUN 实际试着往外连，数一数漏出去几次（不改任何东西）
  sudo ./airtight.sh up --config auto        自动从运行中的内核读取配置（推荐）
  sudo ./airtight.sh up --config FILE [--config FILE ...] [--nodes nodes.txt]
       选项：--tun NAME  --no-lan  --allow-lan-dns  --no-forward  --no-core-direct
             --any-tun          接受任意 TUN 名称（默认只放行配置里内核自己的 TUN）
             --allow-vpn 主机   同时放行另一个 VPN 的服务器（可重复）；它的网卡用 --tun 名称 放行
             --trusted-lan      只在用 trust 标记过的网络上放行局域网
  sudo ./airtight.sh trust [备注] | untrust [MAC|--all] | networks
                                             把当前网络（按网关）标为可信 / 取消 / 列出
  sudo ./airtight.sh policy [set 键 值 | reset] [--apply]
                                             每次 up 都会加上的选项：trusted-lan on|off、any-tun on|off、
                                             allow-vpn "主机 ..."、tun "名称 ..."（值为空即清除）
  sudo ./airtight.sh nodes --config auto     预览将被放行的第一跳地址
  sudo ./airtight.sh boot-dns --config auto  预览将被放行的引导 DNS（从配置中读取）
  sudo ./airtight.sh pause 120               临时放行 120 秒（Wi-Fi 认证页），到时或 Ctrl-C 自动恢复
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     systemd 开机兜底（早于代理启动）
  sudo ./airtight.sh guard [--loop]          检查规则（一次，或持续检查），被改动时用上次保存的规则重新加固
  sudo ./airtight.sh guard-install | guard-uninstall
                                             systemd 服务（airtight-guard）持续运行 guard --loop，
                                             状态写在 /etc/airtight/guard.json；它不会自行开启防护
  sudo ./airtight.sh helper-install --user NAME | helper-uninstall
                                             默认关闭。开启后该用户可免密码以 root 执行这几个固定命令：
                                             up --config auto [--no-core-direct]、down、pause 120、refresh、status、guard

语言：默认英文；AIRTIGHT_LANG=zh 或系统语言为 zh_* 时显示中文。
EOF
  else cat <<'EOF'
Airtight kill switch for Linux (nftables)

Only LAN, first-hop proxy nodes and bootstrap DNS may leave through the physical
network cards; everything else must go through the TUN. If the proxy dies, the TUN
goes with it and nothing gets out. OUTPUT covers this machine, FORWARD covers Docker,
VMs and hotspot sharing.

Usage:
  sudo ./airtight.sh detect                  find the running core, its config and the TUN
  sudo ./airtight.sh doctor                  check this machine for system-level leak paths
  sudo ./airtight.sh selftest [--to IP:PORT] with the switch on, try to leave around the TUN and count what gets out
  sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
  sudo ./airtight.sh up --config FILE [--config FILE ...] [--nodes nodes.txt]
       options: --tun NAME  --no-lan  --allow-lan-dns  --no-forward  --no-core-direct
                --any-tun          accept any TUN name (default: only the core's own TUN, read from the config)
                --allow-vpn HOST   let another VPN's server through too (repeat for more); add --tun NAME for its card
                --trusted-lan      open the LAN only on networks marked with "trust"
  sudo ./airtight.sh trust [LABEL] | untrust [MAC|--all] | networks
                                             mark this network (its gateway) as trusted, unmark it, list them
  sudo ./airtight.sh policy [set KEY VALUE | reset] [--apply]
                                             options every up adds: trusted-lan on|off, any-tun on|off,
                                             allow-vpn "HOST ...", tun "NAME ..." (empty value clears)
  sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
  sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
  sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     protect from boot with systemd
  sudo ./airtight.sh guard [--loop]          check the rules (once, or all the time) and re-arm them from the saved
                                             set when they were changed
  sudo ./airtight.sh guard-install | guard-uninstall
                                             a systemd service (airtight-guard) that runs guard --loop; its status
                                             is in /etc/airtight/guard.json. It never turns protection on by itself
  sudo ./airtight.sh helper-install --user NAME | helper-uninstall
                                             off by default. Lets that user run, without a password, exactly:
                                             up --config auto [--no-core-direct], down, pause 120, refresh,
                                             status, guard. No network port, no arguments from the caller

Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
EOF
  fi
}

die()  { echo "airtight: $*" >&2; exit 1; }
info() { echo "airtight: $*"; }
note() { echo "airtight: $*" >&2; }
need_root() { [[ $EUID -eq 0 ]] || die "$(L "Root privileges required (run with sudo)" "需要 root 权限（sudo）")"; }
need_nft()  { command -v nft >/dev/null || die "$(L "nft not found: install nftables" "未找到 nft，请安装 nftables")"; }

is_ipv4() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]]; }
is_ipv6() { [[ $1 == *:* ]]; }
is_ip_any() { is_ipv4 "$1" || is_ipv6 "$1"; }

# ------------------------------------------------------------------ node parsing
# Parse the proxies list entry by entry, telling first hops from landings (nodes with dialer-proxy)
# Landings are reached only through the chain and never allowed direct: a config mistake would show the landing provider your real IP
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

# extract_servers first|landing file...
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
  if is_ip_any "$h"; then echo "$h"; return; fi
  getent ahosts "$h" 2>/dev/null | awk '{print $1}' | sort -u || true
}

# ------------------------------------------------------------------ client detection
# Read -d / -f from the running core's command line, whatever the client is
core_processes() {
  local p comm
  for p in /proc/[0-9]*; do
    comm=$(cat "$p/comm" 2>/dev/null) || continue
    [[ $comm =~ $CORE_RE ]] && echo "${p#/proc/} $comm"
  done
  return 0
}

core_args() {  # pid → prints "dir<TAB>file" (mihomo: -d DIR -f FILE; sing-box: -D/--directory DIR, -c/--config FILE,
               # -C/--config-directory DIR, which names the configs and so wins over the working directory)
  local -a argv; local dir="" cdir="" file="" i
  mapfile -d '' -t argv < "/proc/$1/cmdline" 2>/dev/null || return 0
  for ((i = 0; i < ${#argv[@]}; i++)); do
    case ${argv[i]} in
      -d|-D|--directory) dir=${argv[i+1]:-} ;;
      --directory=*) dir=${argv[i]#*=} ;;
      -C|--config-directory) cdir=${argv[i+1]:-} ;;
      --config-directory=*) cdir=${argv[i]#*=} ;;
      -f|-c|--config) file=${argv[i+1]:-} ;;
      --config=*) file=${argv[i]#*=} ;;
    esac
  done
  [[ -z $dir ]] && dir=$(readlink "/proc/$1/cwd" 2>/dev/null || true)
  [[ -n $file && $file != /* && -n $dir ]] && file="$dir/$file"   # relative to the working directory
  [[ -n $cdir ]] && dir=$cdir
  [[ -z $file && -n $dir && -r $dir/config.yaml ]] && file="$dir/config.yaml"
  [[ -z $file && -n $dir && -r $dir/config.json ]] && file="$dir/config.json"
  printf '%s\t%s\n' "$dir" "$file"
}

user_home() { getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6; }

known_dirs() {
  local h; h=$(user_home)
  printf '%s\n' \
    "$h/.local/share/io.github.clash-verge-rev.clash-verge-rev" \
    "$h/.config/io.github.clash-verge-rev.clash-verge-rev" \
    "$h/.config/mihomo-party" "$h/.config/clash-party" \
    "$h/.local/share/com.follow.clash" "$h/.config/mihomo" "$h/.config/clash" \
    /etc/mihomo /etc/clash /opt/mihomo \
    "$h/.config/sing-box" /etc/sing-box /usr/local/etc/sing-box
}

# Proxy configs in a folder: mihomo YAML with proxies, sing-box JSON with outbounds
configs_in() {
  find "$1" -maxdepth 3 -name '*.yaml' -size -20M -exec grep -l '^proxies:' {} + 2>/dev/null
  find "$1" -maxdepth 3 -name '*.json' -size -20M -exec grep -l '"outbounds"' {} + 2>/dev/null
  return 0
}

# Print the configs found automatically (running core first, then known directories)
auto_configs() {
  local pid comm dir file found=""
  while read -r pid comm; do
    IFS=$'\t' read -r dir file < <(core_args "$pid")
    [[ -n $file && -r $file ]] && { echo "$file"; found=1; }
    [[ -n $dir && -d $dir ]] && configs_in "$dir" && found=1
  done < <(core_processes)
  if [[ -z $found ]]; then
    while read -r dir; do
      [[ -d $dir ]] && configs_in "$dir"
    done < <(known_dirs)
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

# routing-mark values set in the configs (top-level key)
extract_marks() {
  local f
  for f in "$@"; do
    if is_json "$f"; then json_facts "$f" | awk -F '\t' '$1 == "mark" { print $2 }'
    else awk '/^routing-mark:[ \t]*[0-9xXa-fA-F]+/ { sub(/^routing-mark:[ \t]*/, ""); sub(/[ \t#].*$/, ""); print }' "$f"; fi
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

# Landing addresses of chain proxies (resolved). Nothing may reach them directly, not even the core:
# a landing is only ever reached through the front, so a direct connection would be a config mistake.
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
  if [[ ${#files[@]} -gt 0 ]]; then
    local m
    while IFS= read -r m; do
      [[ -n $m && " ${CORE_MARKS[*]} " != *" $m "* ]] && CORE_MARKS+=("$m")
    done < <(extract_marks "${files[@]}")
  fi
  if [[ ${#boot_found[@]} -gt 0 ]]; then
    BOOTSTRAP_V4=("${boot_found[@]}")
    note "$(L "Bootstrap DNS from the config: ${boot_found[*]}" "使用配置中的引导 DNS：${boot_found[*]}")"
  fi
}

collect_nodes() {
  local -a configs=(); local nodes_file="" line
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config)
        if [[ $2 == auto ]]; then
          mapfile -t _auto < <(auto_configs | sort -u)
          [[ ${#_auto[@]} -gt 0 ]] || die "$(L "No config found automatically: start your proxy client first, or pass --config FILE" "未自动识别到配置：请先启动代理客户端，或用 --config 指定文件")"
          note "$(L "Found ${#_auto[@]} config file(s)" "自动识别到 ${#_auto[@]} 个配置文件")"
          configs+=("${_auto[@]}")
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
    if [[ -n $nodes_file ]]; then
      [[ -r $nodes_file ]] || die "$(L "Cannot read node list: $nodes_file" "无法读取节点列表：$nodes_file")"
      grep -vE '^[[:space:]]*(#|$)' "$nodes_file"
    fi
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

# The config's tun section: "enable<TAB>device<TAB>address" per file, "-" when not set (read splits on tabs as
# whitespace, so an empty field would shift the next one into its place); block or inline form; sing-box: its tun inbounds
extract_tun() {
  local f
  for f in "$@"; do
    if is_json "$f"; then json_facts "$f" | awk -F '\t' '$1 == "tun" { print 1 "\t" ($2 == "" ? "-" : $2) "\t" ($3 == "" ? "-" : $3) }'; continue; fi
    awk '
      function out() { if (intun) print en "\t" (d == "" ? "-" : d) "\t-"; intun = 0 }
      /^tun:[ \t]*\{/ { s = $0; en = (s ~ /enable:[ \t]*true/) ? 1 : 0; d = ""
        if (match(s, /device:[ \t]*["\x27]?[A-Za-z0-9_.-]+/)) { d = substr(s, RSTART, RLENGTH); sub(/^device:[ \t]*["\x27]?/, "", d) }
        print en "\t" (d == "" ? "-" : d) "\t-"; next }
      /^[^ \t#]/ { out(); intun = ($0 ~ /^tun:[ \t]*(#.*)?$/); en = 0; d = ""; next }
      intun && /^[ \t]+enable:[ \t]*true/ { en = 1 }
      intun && /^[ \t]+device:/ { d = $0; sub(/^[ \t]+device:[ \t]*["\x27]?/, "", d); sub(/["\x27]?[ \t]*(#.*)?$/, "", d) }
      END { out() }
    ' "$f"
  done
}

# The core's own TUN, from the configs: its device name when set, else the card that holds the TUN's
# address (mihomo's 198.18.0.1 when the config names none), else the core's default name (mihomo Meta*,
# sing-box tunN). Nothing when no config turns TUN on.
core_tun() {
  local -a files=(); local f en d a names="" live
  while IFS= read -r f; do [[ -n $f && -r $f ]] && files+=("$f"); done < <(config_files "$@")
  [[ ${#files[@]} -gt 0 ]] || return 0
  while IFS=$'\t' read -r en d a; do
    [[ $en == 1 ]] || continue
    [[ $d == - ]] && d=""
    [[ $a == - ]] && a=""
    if [[ -n $d ]]; then [[ $d =~ ^[A-Za-z0-9_.-]{1,15}$ ]] && names="$names $d"
    elif [[ -n $a ]]; then names="$names ${a%%/*}@tun*"
    else names="$names 198.18.0.1@Meta*"; fi
  done < <(extract_tun "${files[@]}")
  [[ -n $names ]] || return 0
  for d in $names; do
    if [[ $d == *@* ]]; then
      a=${d%%@*}
      live=$(ip -o -4 addr show 2>/dev/null | awk -v a="$a" 'index($4, a "/") == 1 { print $2; exit }') || true
      if [[ -n $live && $live =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then echo "$live"; else echo "${d#*@}"; fi
    else echo "$d"; fi
  done | sort -u
}

# This network, told by its gateway's MAC address (lower case); nothing when it cannot be told
current_net() {
  local gw dev mac
  read -r gw dev < <(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) { if ($i == "via") g = $(i+1); if ($i == "dev") d = $(i+1) } print g, d; exit }') || true
  [[ -n ${gw:-} && -n ${dev:-} ]] || return 0
  mac=$(ip neigh show "$gw" dev "$dev" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "lladdr") { print tolower($(i+1)); exit } }')
  [[ $mac =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] && echo "$mac"
  return 0
}
net_trusted() {
  local mac; mac=$(current_net)
  [[ -n $mac && -r $NET_TRUST ]] && awk -v m="$mac" '$1 == m { f = 1 } END { exit !f }' "$NET_TRUST"
}
want_profile() { if net_trusted; then echo lan; else echo nolan; fi; }

# ------------------------------------------------------------------ rules
join_by() { local IFS=","; echo "$*"; }

render_ruleset() {
  local -a v4=() v6=(); local a t
  for a in "$@"; do if is_ipv6 "$a"; then v6+=("$a"); else v4+=("$a"); fi; done
  local e4="" e6=""
  [[ ${#v4[@]} -gt 0 ]] && e4=" elements = { $(join_by "${v4[@]}") };"
  [[ ${#v6[@]} -gt 0 ]] && e6=" elements = { $(join_by "${v6[@]}") };"

  echo "table inet $TABLE {"
  echo "  set nodes4 { type ipv4_addr; flags interval; auto-merge;$e4 }"
  echo "  set nodes6 { type ipv6_addr; flags interval; auto-merge;$e6 }"
  echo "  set boot4  { type ipv4_addr; elements = { $(join_by "${BOOTSTRAP_V4[@]}") }; }"
  local l4=() l6=() la
  for la in ${LAND_ADDRS[@]+"${LAND_ADDRS[@]}"}; do if is_ipv6 "$la"; then l6+=("$la"); else l4+=("$la"); fi; done
  local f4="" f6=""
  [[ ${#l4[@]} -gt 0 ]] && f4=" elements = { $(join_by "${l4[@]}") };"
  [[ ${#l6[@]} -gt 0 ]] && f6=" elements = { $(join_by "${l6[@]}") };"
  echo "  set land4 { type ipv4_addr; flags interval; auto-merge;$f4 }"
  echo "  set land6 { type ipv6_addr; flags interval; auto-merge;$f6 }"
  local p4=() p6=() va
  for va in ${VPN_ADDRS[@]+"${VPN_ADDRS[@]}"}; do if is_ipv6 "$va"; then p6+=("$va"); else p4+=("$va"); fi; done
  local g4="" g6=""
  [[ ${#p4[@]} -gt 0 ]] && g4=" elements = { $(join_by "${p4[@]}") };"
  [[ ${#p6[@]} -gt 0 ]] && g6=" elements = { $(join_by "${p6[@]}") };"
  echo "  set vpn4 { type ipv4_addr; flags interval; auto-merge;$g4 }"
  echo "  set vpn6 { type ipv6_addr; flags interval; auto-merge;$g6 }"
  echo "  set lan4 { type ipv4_addr; flags interval; elements = { $(join_by "${LAN_V4[@]}") }; }"
  echo "  set lan6 { type ipv6_addr; flags interval; elements = { $(join_by "${LAN_V6[@]}") }; }"

  local chain
  for chain in output forward; do
    [[ $chain == forward && $OPT_FORWARD == no ]] && continue
    echo "  chain $chain {"
    echo "    type filter hook $chain priority filter; policy drop;"
    [[ $chain == output ]] && echo "    oifname \"lo\" accept"
    for t in "${TUN_NAMES[@]}"; do echo "    oifname \"$t\" accept"; done
    echo "    ct direction reply accept            # replies to inbound connections (keeps SSH and port forwards)"
    [[ $chain == output ]] && echo "    ip daddr @land4 drop                  # landings: only ever through the front, never direct" \
      && echo "    ip6 daddr @land6 drop"
    [[ $chain == output && $OPT_CORE == yes ]] && echo "    meta mark { $(join_by "${CORE_MARKS[@]}") } accept   # the proxy core's own connections, DIRECT rules included"
    if [[ $OPT_LAN == yes ]]; then
      if [[ $OPT_LAN_DNS == no ]]; then
        echo "    ip daddr @lan4 meta l4proto { tcp, udp } th dport { 53, 853 } counter drop   # no DNS to the router around the TUN"
        echo "    ip6 daddr @lan6 meta l4proto { tcp, udp } th dport { 53, 853 } counter drop"
      fi
      echo "    ip daddr @lan4 accept"
      echo "    ip6 daddr @lan6 accept"
    fi
    [[ $chain == output ]] && echo "    udp sport 68 udp dport 67 accept      # DHCP"
    echo "    ip daddr @nodes4 accept"
    echo "    ip6 daddr @nodes6 accept"
    [[ $chain == output ]] && echo "    ip daddr @vpn4 accept                 # another VPN's servers (--allow-vpn)" \
      && echo "    ip6 daddr @vpn6 accept"
    echo "    ip daddr @boot4 tcp dport { 53, 443 } accept"
    echo "    ip daddr @boot4 udp dport 53 accept"
    echo "    limit rate 10/minute log prefix \"airtight-$chain-drop: \" level info"
    echo "    counter drop"
    echo "  }"
  done
  echo "}"
}

sha256_of() { sha256sum "$1" | awk '{print $1}'; }
# What guard compares: the loaded table without counters
rules_fp() { nft -s list table inet "$TABLE" 2>/dev/null | sha256sum | awk '{print $1}'; }

# One Airtight command at a time changes the rules (up, refresh, boot, down, pause, guard)
LOCK_HELD=no
lock_take() {  # seconds to wait → 1 when still busy after that
  [[ $LOCK_HELD == yes ]] && return 0
  mkdir -p "$STATE_DIR"
  exec 9>>"$LOCK_FILE" || return 1
  flock -w "${1:-30}" 9 || { exec 9>&-; return 1; }
  LOCK_HELD=yes
}
lock_drop() { if [[ $LOCK_HELD == yes ]]; then flock -u 9 2>/dev/null || true; exec 9>&-; LOCK_HELD=no; fi; return 0; }

# Load a checked rule file in one transaction: the old table is swapped for the new one at once, so a
# refresh never leaves a moment with no rules ("add" makes the delete safe when the table doesn't exist yet).
load_rules_file() {
  local f=$1 swap
  swap=$(mktemp) || return 1
  { echo "add table inet $TABLE"; echo "delete table inet $TABLE"; cat "$f"; } > "$swap"
  if ! nft -f "$swap"; then rm -f "$swap"; return 1; fi
  rm -f "$swap"
}

apply_ruleset() {
  local tmp lan_was=$OPT_LAN profile=""; tmp=$(mktemp)
  if [[ $OPT_TRUSTED_LAN == yes && $OPT_LAN == yes ]]; then
    # Both rule sets now, from the same addresses; guard only ever swaps between these two
    mkdir -p "$STATE_DIR"
    OPT_LAN=yes; render_ruleset "$@" > "$VARIANT_LAN.new"
    OPT_LAN=no;  render_ruleset "$@" > "$VARIANT_NOLAN.new"
    OPT_LAN=$lan_was
    nft -c -f "$VARIANT_LAN.new" && nft -c -f "$VARIANT_NOLAN.new" ||
      { rm -f "$tmp" "$VARIANT_LAN.new" "$VARIANT_NOLAN.new"; die "$(L "Rule check failed" "规则校验失败")"; }
    chmod 600 "$VARIANT_LAN.new" "$VARIANT_NOLAN.new"
    mv -f "$VARIANT_LAN.new" "$VARIANT_LAN"; mv -f "$VARIANT_NOLAN.new" "$VARIANT_NOLAN"
    { echo "lan $(sha256_of "$VARIANT_LAN")"; echo "nolan $(sha256_of "$VARIANT_NOLAN")"; } > "$VARIANT_SUM"
    profile=$(want_profile)
    if [[ $profile == lan ]]; then cp "$VARIANT_LAN" "$tmp"; else cp "$VARIANT_NOLAN" "$tmp"; fi
  else
    rm -f "$VARIANT_LAN" "$VARIANT_NOLAN" "$VARIANT_SUM" "$PROFILE_FILE"
    render_ruleset "$@" > "$tmp"
  fi
  nft -c -f "$tmp" || { rm -f "$tmp"; die "$(L "Rule check failed" "规则校验失败")"; }
  lock_take 30 || { rm -f "$tmp"; die "$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"; }
  load_rules_file "$tmp" || { rm -f "$tmp"; lock_drop; die "$(L "Could not load the rules" "规则加载失败")"; }
  # Keep what was just loaded, for guard
  mkdir -p "$STATE_DIR"
  cp "$tmp" "$RULES_FILE.new" && chmod 600 "$RULES_FILE.new" && mv -f "$RULES_FILE.new" "$RULES_FILE"
  sha256_of "$RULES_FILE" > "$RULES_SUM"
  rules_fp > "$FP_FILE"
  chmod 644 "$RULES_SUM" "$FP_FILE"
  if [[ -n $profile ]]; then echo "$profile" > "$PROFILE_FILE"; chmod 644 "$PROFILE_FILE"; fi
  rm -f "$tmp" "$PAUSED_FILE"
  lock_drop
}

# Trusted-LAN mode: load the rule set this network calls for, when it is not the one loaded.
# Only one of the two sets Up rendered, and only when its checksum holds. Caller holds the lock.
# Prints the new profile when it switched; returns 1 when it should have switched but could not.
switch_profile() {
  [[ -s $VARIANT_SUM && -s $VARIANT_LAN && -s $VARIANT_NOLAN ]] || return 0
  local want have file sum
  want=$(want_profile); have=$(cat "$PROFILE_FILE" 2>/dev/null || true)
  [[ $want != "$have" ]] || return 0
  if [[ $want == lan ]]; then file=$VARIANT_LAN; else file=$VARIANT_NOLAN; fi
  sum=$(awk -v k="$want" '$1 == k { print $2 }' "$VARIANT_SUM")
  [[ ! -L $file && -n $sum && $(sha256_of "$file") == "$sum" ]] || return 1
  nft -c -f "$file" >/dev/null 2>&1 && load_rules_file "$file" || return 1
  cp "$file" "$RULES_FILE.new" && chmod 600 "$RULES_FILE.new" && mv -f "$RULES_FILE.new" "$RULES_FILE"
  sha256_of "$RULES_FILE" > "$RULES_SUM"; rules_fp > "$FP_FILE"; chmod 644 "$RULES_SUM" "$FP_FILE"
  echo "$want" > "$PROFILE_FILE"; chmod 644 "$PROFILE_FILE"
  echo "$want"
}

# Parse flags (--config/--nodes are collected as-is into the PASS array)
PASS=()
need_val() { [[ $# -ge 2 ]] || die "$(L "$1 needs a value" "$1 需要一个参数")"; }
parse_flags() {
  PASS=(); TUN_EXTRA=(); VPN_HOSTS=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes) need_val "$@"; PASS+=("$1" "$2"); shift 2 ;;
      --tun) need_val "$@"
        [[ $2 =~ ^[A-Za-z0-9_.*-]{1,16}$ ]] || die "$(L "Not an interface name: $2" "不是网卡名称：$2")"
        TUN_EXTRA+=("$2"); PASS+=("$1" "$2"); shift 2 ;;
      --any-tun) OPT_ANY_TUN=yes; PASS+=("$1"); shift ;;
      --allow-vpn) need_val "$@"
        [[ $2 =~ ^[A-Za-z0-9.:_/-]{1,253}$ ]] || die "$(L "Not a host or address: $2" "不是主机名或地址：$2")"
        VPN_HOSTS+=("$2"); PASS+=("$1" "$2"); shift 2 ;;
      --trusted-lan) OPT_TRUSTED_LAN=yes; PASS+=("$1"); shift ;;
      --no-lan) OPT_LAN=no; PASS+=("$1"); shift ;;
      --allow-lan-dns) OPT_LAN_DNS=yes; PASS+=("$1"); shift ;;
      --no-forward) OPT_FORWARD=no; PASS+=("$1"); shift ;;
      --no-core-direct) OPT_CORE=no; PASS+=("$1"); shift ;;
      *) die "$(L "Unknown option: $1" "未知参数：$1")" ;;
    esac
  done
}

load_saved_flags() {
  [[ -r $ARGS_FILE ]] || return 0
  local -a saved pol=(); eval "saved=($(cat "$ARGS_FILE"))"
  mapfile -t pol < <(policy_flags 2>/dev/null)
  parse_flags "${saved[@]}" ${pol[@]+"${pol[@]}"}
  load_caches_extra
}
# The pinned TUN names and the other VPN's addresses saved at up (no lookups)
load_caches_extra() {
  if [[ -s $TUN_CACHE ]]; then mapfile -t TUN_NAMES < "$TUN_CACHE"
  else TUN_NAMES=("${TUN_ANY[@]}" ${TUN_EXTRA[@]+"${TUN_EXTRA[@]}"}); fi
  VPN_ADDRS=(); [[ -s $VPN_CACHE ]] && mapfile -t VPN_ADDRS < "$VPN_CACHE"
  return 0
}

# The policy as flags, one per line. Ignored (with a note) unless root owns it and nobody else may write it.
policy_ok() {
  [[ -f $POLICY_FILE && ! -L $POLICY_FILE ]] || return 1
  local st; st=$(stat -c '%u %a' "$POLICY_FILE" 2>/dev/null) || return 1
  [[ ${st%% *} == 0 ]] && ! (( (8#${st##* }) & 8#022 ))
}
policy_flags() {
  [[ -e $POLICY_FILE ]] || return 0
  if ! policy_ok; then
    note "$(L "Ignoring $POLICY_FILE: it must be a root-owned file that only root can write" "忽略 ${POLICY_FILE}：它必须属于 root 且只有 root 可写")" >&2
    return 0
  fi
  local line k v x; local -a items
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ $line =~ ^(trusted-lan|any-tun)=(on|off)$ ]]; then
      [[ ${BASH_REMATCH[2]} == on ]] && echo "--${BASH_REMATCH[1]}"
    elif [[ $line =~ ^(allow-vpn|tun)=(.*)$ ]]; then
      k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
      read -ra items <<< "$v"
      for x in ${items[@]+"${items[@]}"}; do echo "--$k"; echo "$x"; done
    else
      note "$(L "Ignoring a policy line: $line" "忽略一行策略：$line")" >&2
    fi
  done < "$POLICY_FILE"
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
      local key=${2:-} val=${3:-} x; local -a items
      [[ " $POLICY_KEYS " == *" $key "* ]] || die "$(L "Policy keys: $POLICY_KEYS" "可用的键：$POLICY_KEYS")"
      [[ $# -le 3 ]] || die "$(L "Give the value in one argument (quote a list)" "值请放在一个参数里（列表请加引号）")"
      read -ra items <<< "${val//,/ }"; val=${items[*]+"${items[*]}"}    # one space between items, no globbing
      case $key in
        trusted-lan|any-tun) [[ $val == on || $val == off ]] || die "$(L "$key takes on or off" "$key 只能是 on 或 off")" ;;
        allow-vpn) for x in ${items[@]+"${items[@]}"}; do [[ $x =~ ^[A-Za-z0-9.:_/-]{1,253}$ ]] || die "$(L "Not a host or address: $x" "不是主机名或地址：$x")"; done ;;
        tun) for x in ${items[@]+"${items[@]}"}; do [[ $x =~ ^[A-Za-z0-9_.*-]{1,16}$ ]] || die "$(L "Not an interface name: $x" "不是网卡名称：$x")"; done ;;
      esac
      mkdir -p "$STATE_DIR"
      { [[ -r $POLICY_FILE ]] && grep -v "^$key=" "$POLICY_FILE"; [[ -z $val || $val == off ]] || echo "$key=$val"; } > "$POLICY_FILE.new" || true
      chown root:root "$POLICY_FILE.new" 2>/dev/null || true; chmod 644 "$POLICY_FILE.new"; mv -f "$POLICY_FILE.new" "$POLICY_FILE"
      info "$(L "Policy: $key=${val:-(cleared)}. It takes effect on the next up or refresh." "策略：$key=${val:-（已清除）}，下次 up 或 refresh 时生效")"
      policy_apply "$apply" ;;
    *) die "$(L "Use: policy [set KEY VALUE | reset] [--apply]" "用法：policy [set 键 值 | reset] [--apply]")" ;;
  esac
}

# ------------------------------------------------------------------ commands
cmd_up() {
  need_root; need_nft
  local -a cli=("$@") pol=()
  mapfile -t pol < <(policy_flags)
  parse_flags "${cli[@]}" ${pol[@]+"${pol[@]}"}
  [[ ${#pol[@]} -eq 0 ]] || info "$(L "Policy adds: ${pol[*]}" "策略附加：${pol[*]}")"
  local -a pass=("${PASS[@]}")
  printf '%s\n' "${pass[@]}" | grep -qE '^--(config|nodes)$' || die "$(L "Give at least --config (auto works) or --nodes" "至少提供 --config（可用 auto）或 --nodes")"

  local -a addrs
  mapfile -t addrs < <(collect_nodes "${pass[@]}")
  [[ ${#addrs[@]} -gt 0 ]] || die "$(L "No first-hop node address resolved; refusing to turn on (the proxy itself would be blocked)" "没有解析到任何第一跳节点地址，拒绝启用（否则代理也会被挡住）")"

  load_boot "${pass[@]}"
  mkdir -p "$STATE_DIR"
  printf '%q ' "${cli[@]}" > "$ARGS_FILE"     # the policy is read again at every up, refresh and boot
  printf '%s\n' "${addrs[@]}" > "$NODES_CACHE"
  printf '%s\n' "${BOOTSTRAP_V4[@]}" > "$BOOT_CACHE"
  printf '%s\n' "${CORE_MARKS[@]}" > "$MARKS_CACHE"
  mapfile -t LAND_ADDRS < <(landing_addrs "${pass[@]}")
  printf '%s\n' ${LAND_ADDRS[@]+"${LAND_ADDRS[@]}"} > "$LAND_CACHE"
  local -a pinned=()
  [[ $OPT_ANY_TUN == yes ]] || mapfile -t pinned < <(core_tun "${pass[@]}")
  if [[ ${#pinned[@]} -gt 0 ]]; then
    TUN_NAMES=("${pinned[@]}")
    note "$(L "TUN pinned to the core's own: ${pinned[*]}" "TUN 已限定为内核自己的：${pinned[*]}")"
  else
    TUN_NAMES=("${TUN_ANY[@]}")
    [[ $OPT_ANY_TUN == yes ]] || note "$(L "No tun section in the config, so any TUN name is accepted (${TUN_ANY[*]}); pass --tun NAME to pin it" "配置中没有 tun 段，接受任意 TUN 名称（${TUN_ANY[*]}）；可用 --tun 名称 限定")"
  fi
  local x; for x in ${TUN_EXTRA[@]+"${TUN_EXTRA[@]}"}; do [[ " ${TUN_NAMES[*]} " == *" $x "* ]] || TUN_NAMES+=("$x"); done
  printf '%s\n' "${TUN_NAMES[@]}" > "$TUN_CACHE"
  VPN_ADDRS=()
  if [[ ${#VPN_HOSTS[@]} -gt 0 ]]; then
    mapfile -t VPN_ADDRS < <(for x in "${VPN_HOSTS[@]}"; do resolve_host "$x"; done | sort -u)
    [[ ${#VPN_ADDRS[@]} -gt 0 ]] || die "$(L "No address resolved for --allow-vpn ${VPN_HOSTS[*]}" "--allow-vpn ${VPN_HOSTS[*]} 没有解析到地址")"
    note "$(L "Another VPN's servers allowed: ${VPN_ADDRS[*]}" "放行另一个 VPN 的服务器：${VPN_ADDRS[*]}")"
  fi
  printf '%s\n' ${VPN_ADDRS[@]+"${VPN_ADDRS[@]}"} > "$VPN_CACHE"
  apply_ruleset "${addrs[@]}"
  mark_active
  [[ $OPT_TRUSTED_LAN == yes ]] && info "$(L "LAN on this network: $([[ $(cat "$PROFILE_FILE" 2>/dev/null) == lan ]] && echo "open (trusted)" || echo "closed (not trusted; run trust to mark it)")" "本网络的局域网：$([[ $(cat "$PROFILE_FILE" 2>/dev/null) == lan ]] && echo "放行（可信）" || echo "封锁（未标为可信，可执行 trust）")")"
  info "$(L "On: ${#addrs[@]} first-hop addresses allowed; LAN DNS $([[ $OPT_LAN_DNS == yes ]] && echo allowed || echo blocked); forwarded traffic $([[ $OPT_FORWARD == yes ]] && echo covered || echo not covered)" "已启用：放行 ${#addrs[@]} 个第一跳地址；局域网 DNS $([[ $OPT_LAN_DNS == yes ]] && echo 放行 || echo 封锁)；转发流量 $([[ $OPT_FORWARD == yes ]] && echo 受控 || echo 不管)")"
}

cmd_refresh() {
  [[ -r $ARGS_FILE ]] || die "$(L "No saved options: run up first" "没有历史参数，请先执行 up")"
  local -a saved; eval "saved=($(cat "$ARGS_FILE"))"
  cmd_up "${saved[@]}"
}

# At boot or resume, use the cached resolved addresses (no DNS and no running proxy needed)
cmd_boot() {
  need_root; need_nft
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  load_saved_flags
  [[ -s $BOOT_CACHE ]] && mapfile -t BOOTSTRAP_V4 < "$BOOT_CACHE"
  [[ -s $MARKS_CACHE ]] && mapfile -t CORE_MARKS < "$MARKS_CACHE"
  [[ -s $LAND_CACHE ]] && mapfile -t LAND_ADDRS < "$LAND_CACHE"
  local -a addrs; mapfile -t addrs < "$NODES_CACHE"
  apply_ruleset "${addrs[@]}"
  info "$(L "Boot rules active (${#addrs[@]} first-hop addresses)" "兜底规则已生效（${#addrs[@]} 个第一跳地址）")"
}

cmd_down() {
  need_root; need_nft
  # Down always works: it waits a little for a running guard pass, then goes ahead anyway.
  # The marker goes first, so a guard pass that starts now leaves the rules alone.
  if [[ -d $STATE_DIR ]]; then lock_take 10 || true; fi
  rm -f "$STATE_DIR/active" "$PAUSED_FILE" "$SELFTEST_STATUS"
  if nft list table inet "$TABLE" >/dev/null 2>&1; then
    nft delete table inet "$TABLE"; lock_drop; info "$(L "Off. Your network is back to normal" "已关闭，网络恢复正常")"
  else
    lock_drop; info "$(L "Not on" "未启用")"
  fi
}

cmd_pause() {
  need_root; need_nft
  local secs=${1:-120}
  PAUSE_WAS_ON=no
  [[ $secs =~ ^[0-9]+$ && $secs -ge 1 && $secs -le 3600 ]] || die "$(L "pause needs a number of seconds (1-3600)" "pause 需要秒数（1-3600）")"
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  [[ -e $STATE_DIR/active ]] && PAUSE_WAS_ON=yes
  lock_take 30 || die "$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"
  # The pause ends by itself even if this process is killed: guard re-arms once the time in the marker has passed
  echo $(( $(date +%s) + secs )) > "$PAUSED_FILE"; chmod 644 "$PAUSED_FILE"
  trap 'cmd_boot >/dev/null; [[ $PAUSE_WAS_ON == yes ]] && mark_active; lock_drop; info "$(L "Protection restored" "已恢复防护")"' EXIT
  trap 'exit 130' INT TERM
  nft delete table inet "$TABLE" 2>/dev/null || true
  lock_drop
  info "$(L "Direct traffic allowed for ${secs} seconds: finish the Wi-Fi sign-in. Protection returns when time runs out or on Ctrl-C." "已临时放行 ${secs} 秒：请完成 Wi-Fi 认证。到时或按 Ctrl-C 自动恢复。")"
  sleep "$secs"
}

cmd_status() {
  need_nft
  if nft list table inet "$TABLE" >/dev/null 2>&1; then
    info "$(L "Status: on" "状态：已启用")"
    nft list table inet "$TABLE" | grep -E 'chain|counter packets [1-9]' || true
  else
    info "$(L "Status: off" "状态：未启用")"
  fi
  [[ -r $GUARD_STATUS ]] && info "$(L "Guard: " "守护：")$(cat "$GUARD_STATUS")"
  [[ -r $SELFTEST_STATUS ]] && info "$(L "Last automatic leak test: " "最近一次自动实测：")$(cat "$SELFTEST_STATUS")"
  return 0
}

cmd_detect() {
  local found=0 pid comm dir file
  echo "== $(L "Running core" "运行中的内核")"
  while read -r pid comm; do
    found=1
    IFS=$'\t' read -r dir file < <(core_args "$pid")
    echo "  $comm (pid $pid)"
    echo "    $(L "Working dir: " "工作目录：")${dir:-?}"
    echo "    $(L "Config file: " "配置文件：")${file:-?}"
  done < <(core_processes)
  [[ $found == 1 ]] || echo "  $(L "None found (supported: Clash Verge Rev / Clash Party / FlClash / plain mihomo / sing-box)" "未发现（支持：Clash Verge Rev / Clash Party / FlClash / 裸 mihomo / sing-box）")"
  echo "== $(L "TUN adapter" "TUN 网卡")"
  ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(Meta|Mihomo|mihomo|tun|utun|clash|sing-box)' \
    | sed 's/^/  /' || echo "  $(L "None found (turn on TUN mode in your client)" "未发现（请在客户端中开启 TUN 模式）")"
  echo "== $(L "Configs that --config auto will use" "可用于 --config auto 的配置")"
  auto_configs | sort -u | sed 's/^/  /'
  echo "== $(L "Suggested command" "建议命令")"
  echo "  sudo ${AIRTIGHT_SHOWN:-$0} up --config auto"   # from the app, $0 is a temporary copy: AIRTIGHT_SHOWN names the file it keeps
}

cmd_doctor() {
  local ok=0 warn=0
  pass_() { echo "  [OK]   $*"; ok=$((ok+1)); }
  warn_() { echo "  [WARN] $*"; warn=$((warn+1)); }
  echo "== $(L "Linux leak check" "Linux 防泄漏体检")"
  command -v nft >/dev/null && pass_ "$(L "nftables available" "nftables 可用")" || warn_ "$(L "nftables not installed: the kill switch cannot work" "未安装 nftables：kill switch 无法工作")"
  if [[ -n $(core_processes) ]]; then pass_ "$(L "Proxy core is running" "代理内核正在运行")"; else warn_ "$(L "No proxy core process found" "未发现代理内核进程")"; fi
  if ip -o link show 2>/dev/null | grep -qE ': (Meta|Mihomo|mihomo|tun|utun|clash|sing-box)'; then
    pass_ "$(L "TUN adapter present" "TUN 网卡存在")"; else warn_ "$(L "No TUN adapter: programs that ignore the system proxy go direct" "没有 TUN 网卡：不认系统代理的程序会直连")"; fi
  if nft list table inet "$TABLE" >/dev/null 2>&1; then pass_ "$(L "Kill switch is on" "kill switch 已启用")"; else warn_ "$(L "Kill switch is off" "kill switch 未启用")"; fi
  if [[ $(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 1) == 0 ]] \
     && ip -6 route show default 2>/dev/null | grep -q .; then
    warn_ "$(L "IPv6 default route present: without the kill switch, IPv6 may go direct (with it on, global IPv6 is blocked)" "存在 IPv6 默认路由：若 kill switch 未启用，IPv6 可能直连（启用后 IPv6 全球地址会被拦截）")"
  else pass_ "$(L "No IPv6 default route" "无 IPv6 默认路由")"; fi
  local dns lan_dns=""
  dns=$( { resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}'
           awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null; } | sort -u)
  for s in $dns; do
    [[ $s =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]] && lan_dns+="$s "
  done
  if [[ -n $lan_dns ]]; then
    warn_ "$(L "System DNS points at the LAN ($lan_dns): those queries skip the TUN, which is a leak. Airtight blocks them, so lookups will fail. Set system DNS to a public address (such as 1.1.1.1); the TUN hijacks it and hands it to the core" "系统 DNS 指向局域网（${lan_dns}）：这类查询走局域网路由、绕过 TUN，本身就是泄漏。Airtight 会封锁它们（解析将失败）——请把系统 DNS 改为公网地址（如 223.5.5.5），它会被 TUN 劫持交给内核")"
  else pass_ "$(L "System DNS does not point at the LAN" "系统 DNS 不指向局域网")"; fi
  if command -v resolvectl >/dev/null && systemctl is-active -q systemd-resolved 2>/dev/null; then
    if resolvectl status 2>/dev/null | grep -qiE 'DNSOverTLS.*yes|\+DNSOverTLS'; then
      warn_ "$(L "systemd-resolved uses DNS over TLS, which bypasses the TUN DNS hijack (port 853 is blocked by Airtight)" "systemd-resolved 启用了 DNS over TLS：会绕开 TUN 的 DNS 劫持（853 端口已被 Airtight 规则封锁）")"
    else pass_ "$(L "systemd-resolved does not use DoT" "systemd-resolved 未启用 DoT")"; fi
  fi
  if command -v docker >/dev/null || ip -o link show 2>/dev/null | grep -qE ': (docker0|br-|virbr)'; then
    if nft list chain inet "$TABLE" forward >/dev/null 2>&1; then pass_ "$(L "Container or VM bridge found; the FORWARD chain is covered" "检测到容器/虚拟机网桥，FORWARD 链已受控")"
    else warn_ "$(L "Container or VM bridge found: do not use --no-forward, or container traffic is not protected" "检测到容器/虚拟机网桥：请不要使用 --no-forward，否则容器流量不受 kill switch 保护")"; fi
  fi
  for fw in ufw firewalld; do
    systemctl is-active -q "$fw" 2>/dev/null && warn_ "$(L "$fw is running: they can coexist, but if its rules accept outbound traffic first, check that Airtight still applies (see counters in status)" "$fw 正在运行：可共存，但若其规则先放行出站，请确认 Airtight 规则仍生效（status 查看计数）")"
  done
  local cf
  while IFS= read -r cf; do
    [[ -r $cf ]] || continue
    if is_json "$cf"; then
      # sing-box: a direct outbound that rules use; its connections need route.default_mark
      grep -qE '"outbound"[[:space:]]*:[[:space:]]*"direct"' "$cf" || continue
      if [[ -n $(extract_marks "$cf") ]]; then
        pass_ "$(L "The sing-box config sets route.default_mark, so the core's direct connections keep working with the kill switch on" "sing-box 配置设置了 route.default_mark，kill switch 开启时内核的直连仍可用")"
      else
        warn_ "$(L "$cf routes some sites direct but sets no route.default_mark: while the kill switch is on, those direct connections are blocked. Add \"default_mark\": 6666 under route (make it with airtight_gen.py --linux)" "$cf 有直连规则但没有设置 route.default_mark：kill switch 开启时，这些直连会被拦截。请在 route 下加上 \"default_mark\": 6666（用 airtight_gen.py --linux 生成即可）")"
      fi
      continue
    fi
    grep -qE ',DIRECT' "$cf" || continue
    if grep -qE '^routing-mark:' "$cf"; then
      pass_ "$(L "The config sets routing-mark, so the core's direct connections keep working with the kill switch on" "配置设置了 routing-mark，kill switch 开启时内核的直连仍可用")"
    else
      warn_ "$(L "$cf has DIRECT rules but no routing-mark: while the kill switch is on, those direct connections (such as your own country's sites) are blocked. Add routing-mark: 6666 (Airtight's generated configs already have it)" "$cf 含有 DIRECT 规则但没有 routing-mark：kill switch 开启时，这些直连（例如本国网站）会被拦截。请加上 routing-mark: 6666（Airtight 生成的配置已包含）")"
    fi
  done < <(auto_configs | sort -u)
  echo "== $(L "Result: $ok OK, $warn to look at" "结果：$ok 项正常，$warn 项需要注意")"
}

# selftest [--to IP:PORT ...]: with the kill switch on, leave the way a leaking app would (a TCP connection bound to
# the network card, around the TUN, without the core's mark) and count what gets out. Changes nothing. Refuses while
# the switch is off, when an attempt would show your real address (AIRTIGHT_SELFTEST_FORCE=1 lets the drills check
# that the attempt itself works). Exit 0: every attempt blocked; 1: something got out; 2: nothing could be tested.
SELFTEST_TO=(1.1.1.1:80 1.0.0.1:80)
cmd_selftest() {
  local -a to=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --to) [[ ${2:-} =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$ ]] || die "$(L "--to needs IPv4:PORT" "--to 需要 IPv4:端口")"
            to+=("$2"); shift 2 ;;
      *) die "$(L "Unknown option: $1" "未知选项：$1")" ;;
    esac
  done
  [[ ${#to[@]} -gt 0 ]] || to=("${SELFTEST_TO[@]}")
  if [[ ! -e $STATE_DIR/active && ${AIRTIGHT_SELFTEST_FORCE:-} != 1 ]]; then
    info "$(L "The kill switch is off: nothing to test (an attempt now would show your real address). Turn it on first" "kill switch 未开启：没有可测的（现在去试会暴露你的真实地址）。请先开启")"
    exit 2
  fi
  command -v curl >/dev/null || { info "$(L "selftest needs curl" "实测需要 curl")"; exit 2; }
  local dev
  dev=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); exit } }')
  [[ -n $dev ]] || { info "$(L "No IPv4 default route on a network card: nothing to test" "网卡上没有 IPv4 默认路由：没有可测的")"; exit 2; }
  local rules; rules=$(nft list table inet "$TABLE" 2>/dev/null || true)
  echo "== $(L "Leak self-test: TCP straight out of ${dev}, around the TUN" "防泄漏实测：TCP 绕开 TUN，直接从 ${dev} 出去")"
  local t tc out=0 shut=0
  for t in "${to[@]}"; do
    if grep -qwF "${t%:*}" <<<"$rules"; then
      echo "  [SKIP] $t $(L "is let out on purpose (a proxy node or bootstrap DNS); give another with --to" "是有意放行的地址（代理节点或引导 DNS），请用 --to 换一个")"; continue
    fi
    tc=$(curl -s -o /dev/null --interface "$dev" --connect-timeout 3 -m 4 -w '%{time_connect}' "telnet://$t" </dev/null 2>/dev/null || true)
    if awk -v t="${tc:-0}" 'BEGIN { exit !(t + 0 > 0) }'; then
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
  [[ -r $NODES_CACHE ]] || die "$(L "Run up once first to build the node cache" "请先执行一次 up，生成节点缓存")"
  install_copy
  cat > "$UNIT" <<'EOF'
[Unit]
Description=Airtight kill switch (block non-TUN egress)
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/airtight boot
ExecStop=/usr/local/sbin/airtight down

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable airtight-killswitch.service
  info "$(L "systemd service installed: non-TUN egress is blocked from boot" "已安装 systemd 服务：开机即阻断非 TUN 出站")"
}

cmd_uninstall() {
  need_root
  systemctl disable --now airtight-killswitch.service 2>/dev/null || true
  rm -f "$UNIT"
  guard_installed || helper_installed || rm -f "$COPY"
  systemctl daemon-reload
  info "$(L "Service removed (if rules are still active, run down)" "已卸载服务（当前规则如仍在，请执行 down）")"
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
  local tmp
  if [[ -s $RULES_FILE && -s $RULES_SUM && ! -L $RULES_FILE && $(sha256_of "$RULES_FILE") == "$(cat "$RULES_SUM")" ]]; then
    nft -c -f "$RULES_FILE" >/dev/null 2>&1 || return 1
    load_rules_file "$RULES_FILE" || return 1
  elif [[ -s $NODES_CACHE ]]; then
    load_saved_flags
    [[ -s $BOOT_CACHE ]] && mapfile -t BOOTSTRAP_V4 < "$BOOT_CACHE"
    [[ -s $MARKS_CACHE ]] && mapfile -t CORE_MARKS < "$MARKS_CACHE"
    [[ -s $LAND_CACHE ]] && mapfile -t LAND_ADDRS < "$LAND_CACHE"
    local -a addrs; mapfile -t addrs < "$NODES_CACHE"
    [[ $OPT_TRUSTED_LAN == yes && $(want_profile) == nolan ]] && OPT_LAN=no
    tmp=$(mktemp) || return 1
    render_ruleset "${addrs[@]}" > "$tmp"
    if ! nft -c -f "$tmp" >/dev/null 2>&1 || ! load_rules_file "$tmp"; then rm -f "$tmp"; return 1; fi
    cp "$tmp" "$RULES_FILE.new" && chmod 600 "$RULES_FILE.new" && mv -f "$RULES_FILE.new" "$RULES_FILE" &&
      sha256_of "$RULES_FILE" > "$RULES_SUM"
    rm -f "$tmp"
  else
    return 1
  fi
}

# One guard pass. It never turns protection on by itself: without the active marker it touches nothing.
guard_pass() {
  local reasons="" saved live why="" until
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
  if [[ -e $PAUSED_FILE ]]; then
    until=$(cat "$PAUSED_FILE" 2>/dev/null || echo 0)
    [[ $until =~ ^[0-9]+$ ]] || until=0
    if [[ $(date +%s) -lt $until ]]; then
      lock_drop; guard_status true none paused; info "$(L "Guard: paused for a Wi-Fi sign-in" "守护：正在为 Wi-Fi 认证临时放行")"; return 0
    fi
    rm -f "$PAUSED_FILE"; reasons="pause ran out; "
  fi
  saved=$(cat "$FP_FILE" 2>/dev/null || true)
  live=$(rules_fp)
  if ! nft list table inet "$TABLE" >/dev/null 2>&1; then reasons="${reasons}rules missing; "
  elif [[ -z $saved ]]; then reasons="${reasons}no saved fingerprint; "
  elif [[ $live != "$saved" ]]; then reasons="${reasons}rules changed; "; fi
  reasons=${reasons%; }
  local nrc=0
  if [[ -z $reasons ]]; then
    net_switch || nrc=$?
    [[ $nrc -eq 1 ]] || { lock_drop; return $((nrc / 2)); }
    lock_drop; guard_status true none intact; info "$(L "Guard: rules intact" "守护：规则完好")"; return 0
  fi
  if ! rearm_saved; then
    why="the saved rules could not be loaded"
  else
    live=$(rules_fp)
    if [[ -z $saved ]]; then saved=$live; printf '%s\n' "$saved" > "$FP_FILE"; chmod 644 "$FP_FILE"; fi
    [[ $live == "$saved" ]] || why="rules still differ after the reload"
  fi
  if [[ -z $why ]]; then
    net_switch || nrc=$?
    [[ $nrc -eq 1 ]] || { lock_drop; return $((nrc / 2)); }
  fi
  lock_drop
  if [[ -z $why ]]; then
    guard_status true rearmed "$reasons"
    info "$(L "Guard: re-armed from the saved rules ($reasons)" "守护：已用保存的规则重新加固（${reasons}）")"
    return 0
  fi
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

# A cheap look at what guard checks
quick_fp() {
  {
    nft -s list table inet "$TABLE" 2>/dev/null || echo missing
    [[ -e $STATE_DIR/active ]] && echo active
    [[ -s $VARIANT_SUM ]] && { current_net; cat "$NET_TRUST" 2>/dev/null; }
    cat "$PAUSED_FILE" "$FP_FILE" 2>/dev/null || true
  } | sha256sum | awk '{print $1}'
}

# What a leak test after a change depends on: the default route and the addresses of the cards
net_fp() {
  { ip -4 route show default; ip -4 -o addr show scope global | awk '{print $2, $4}'; } 2>/dev/null | sha256sum | awk '{print $1}'
}

# After a network change, a wake or a re-arm (why): the leak test, run quietly, its count kept in selftest.json for the app.
# Only with the switch on and not paused, so it can never show the real address; it changes nothing.
guard_selftest() {
  [[ -e $STATE_DIR/active && ! -e $PAUSED_FILE ]] || return 0
  command -v curl >/dev/null || return 0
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

# Every 5 s the cheap look; a full pass when it changes, and at least every 30 s. No error ends it.
# A network change or a wake (the wall clock jumps past the tick) also brings a leak test, once things settle.
guard_loop() {
  local last="" cur now last_full=0 net last_net="" last_wall=0 due=0 why="" st_pid="" tick=${AIRTIGHT_GUARD_TICK:-5}
  info "$(L "Guard: watching (a look every 5 s, a full check at least every 30 s)" "守护：开始监视（每 5 秒查看一次，至少每 30 秒完整检查一次）")"
  while :; do
    cur=$(quick_fp 2>/dev/null) || cur=error
    now=$(date +%s) || now=0
    # a pause is watched every tick, so a pause whose process was killed still ends on time
    if [[ $cur != "$last" || -e $PAUSED_FILE || $((now - last_full)) -ge 30 || $now -lt $last_full ]]; then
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
  need_root; need_nft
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
    st=$(stat -c '%u %a' "$p" 2>/dev/null) || return 1
    [[ ${st%% *} == 0 ]] || return 1
    if (( (8#${st##* }) & 8#022 )); then return 1; fi
    [[ $p != / ]] || return 0
    p=$(dirname "$p")
  done
}

# The copy that the boot service, guard and the helper run: root:root 755, byte for byte this script
install_copy() {
  local src want tmp
  src=$(readlink -f "$0")
  [[ -f $src && -r $src ]] || die "$(L "Cannot read this script ($src) to install it" "无法读取本脚本（${src}），无法安装")"
  want=$(sha256_of "$src")
  mkdir -p "$(dirname "$COPY")"
  if [[ $src != "$COPY" ]] && { [[ -L $COPY || ! -f $COPY ]] || [[ $(sha256_of "$COPY") != "$want" ]]; }; then
    tmp=$(mktemp "$(dirname "$COPY")/.airtight.XXXXXX")
    cat "$src" > "$tmp"
    chown root:root "$tmp"; chmod 755 "$tmp"
    mv -f "$tmp" "$COPY"      # a new file: a guard still running the old copy reads on undisturbed
  fi
  chown root:root "$COPY"; chmod 755 "$COPY"
  [[ $(sha256_of "$COPY") == "$want" ]] || { rm -f "$COPY"; die "$(L "The installed copy differs from this script; removed it" "已安装的副本与本脚本不一致，已删除")"; }
  root_path_ok "$COPY" || die "$(L "A folder above $COPY is not root-owned or is writable by others; not using it" "$COPY 的某个上级目录不属于 root 或可被他人写入，不使用")"
}
boot_installed()   { [[ -e $UNIT ]]; }
guard_installed()  { [[ -e $GUARD_UNIT ]]; }
helper_installed() { [[ -e $SUDOERS_FILE || -e $HELPER_JSON ]]; }

cmd_guard_install() {
  need_root; need_nft
  command -v systemctl >/dev/null || die "$(L "systemd not found: run guard --loop from your own service manager" "未找到 systemd：请用你自己的服务管理器运行 guard --loop")"
  install_copy
  rm -f "$GUARD_STATUS"
  local tmp; tmp=$(mktemp "/etc/systemd/system/.airtight-guard.XXXXXX")
  cat > "$tmp" <<EOF
[Unit]
Description=Airtight guard (re-arm the kill switch if its rules are changed)
After=airtight-killswitch.service

[Service]
Type=simple
ExecStart=$COPY guard --loop
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$tmp"; mv -f "$tmp" "$GUARD_UNIT"
  systemctl daemon-reload
  systemctl enable airtight-guard.service >/dev/null 2>&1 || true
  systemctl restart airtight-guard.service
  systemctl is-active -q airtight-guard.service || die "$(L "The guard service did not start" "守护服务未能启动")"
  info "$(L "Guard installed: airtight-guard looks at the rules every 5 s and re-arms them from the saved set. It never turns protection on by itself" "已安装守护：airtight-guard 每 5 秒检查规则，被改动时用保存的规则重新加固；它不会自行开启防护")"
}

cmd_guard_uninstall() {
  need_root
  systemctl disable --now airtight-guard.service >/dev/null 2>&1 || true
  rm -f "$GUARD_UNIT" "$GUARD_STATUS" "$SELFTEST_STATUS"
  rmdir "$STATE_DIR" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  boot_installed || helper_installed || rm -f "$COPY"
  info "$(L "Guard removed" "已卸载守护")"
}

cmd_helper_install() {
  need_root
  local user="" uid a line tmp
  while [[ $# -gt 0 ]]; do
    case $1 in
      --user) need_val "$@"; user=$2; shift 2 ;;
      *) die "$(L "Unknown option: $1" "未知参数：$1")" ;;
    esac
  done
  [[ -n $user ]] || die "$(L "helper-install needs --user NAME" "helper-install 需要 --user NAME")"
  # a plain short user name, so no sudoers keyword (ALL), group (%), uid (#) or alias can slip in
  [[ $user =~ ^[a-z_][a-z0-9_.-]{0,31}$ && $user != ALL ]] || die "$(L "Not a plain user name: $user" "不是普通的用户名：$user")"
  uid=$(id -u "$user" 2>/dev/null) || die "$(L "No such user: $user" "没有这个用户：$user")"
  [[ $uid != 0 ]] || die "$(L "The helper is for a normal user, not root" "辅助程序只给普通用户，不给 root")"
  command -v visudo >/dev/null || die "$(L "visudo not found: install sudo first" "未找到 visudo，请先安装 sudo")"
  grep -Eq '^[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' /etc/sudoers ||
    die "$(L "/etc/sudoers does not read /etc/sudoers.d; leaving it alone" "/etc/sudoers 没有包含 /etc/sudoers.d，不做改动")"
  install_copy
  line=""
  for a in "${HELPER_CMDS[@]}"; do line="${line:+$line, }$COPY $a"; done
  mkdir -p /etc/sudoers.d
  tmp=$(mktemp /etc/sudoers.d/.airtight.XXXXXX)   # a name with a dot: sudo skips it until it is renamed
  {
    echo "# Airtight helper (airtight.sh helper-install): $user may run exactly these commands as root"
    echo "# without a password, with no other arguments. Remove with: sudo airtight helper-uninstall"
    echo "$user ALL = (root) NOPASSWD: $line"
  } > "$tmp"
  chown root:root "$tmp"; chmod 440 "$tmp"
  visudo -cf "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; die "$(L "visudo rejected the helper's sudoers file; nothing changed" "visudo 拒绝了辅助程序的 sudoers 文件，未做改动")"; }
  mv -f "$tmp" "$SUDOERS_FILE"
  visudo -c >/dev/null 2>&1 || { rm -f "$SUDOERS_FILE"; die "$(L "sudo's configuration did not check out with the helper in it; removed it" "加入辅助程序后 sudo 配置校验失败，已移除")"; }
  mkdir -p "$STATE_DIR"; chmod 755 "$STATE_DIR"
  tmp=$(mktemp "$STATE_DIR/.helper.XXXXXX")
  printf '{"user":"%s","uid":%s,"copy":"%s","sha256":"%s","sudoers":"%s","time":"%s"}\n' \
    "$user" "$uid" "$COPY" "$(sha256_of "$COPY")" "$SUDOERS_FILE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp"
  chmod 644 "$tmp"; mv -f "$tmp" "$HELPER_JSON"
  info "$(L "Helper on: $user may run, without a password, sudo $COPY with exactly one of:" "辅助程序已开启：$user 可免密码执行 sudo ${COPY}，参数只能是以下之一：")"
  for a in "${HELPER_CMDS[@]}"; do echo "    $a"; done
}

cmd_helper_uninstall() {
  need_root
  rm -f "$SUDOERS_FILE" "$HELPER_JSON"
  rmdir "$STATE_DIR" 2>/dev/null || true
  boot_installed || guard_installed || rm -f "$COPY"
  info "$(L "Helper removed" "已卸载辅助程序")"
}

# Trusted networks: a network is its gateway's MAC address. Only --trusted-lan reads this list.
cmd_trust() {
  need_root
  local mac label="${*:-}"
  mac=$(current_net)
  [[ -n $mac ]] || die "$(L "Cannot tell this network (no default gateway with a known MAC address)" "无法识别当前网络（没有默认网关或其 MAC 地址）")"
  label=${label//[$'\t\r\n']/ }; label=${label:0:40}
  mkdir -p "$STATE_DIR"
  lock_take 30 || die "$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"
  { [[ -r $NET_TRUST ]] && awk -v m="$mac" '$1 != m' "$NET_TRUST"; echo "$mac${label:+ $label}"; } > "$NET_TRUST.new"
  chmod 644 "$NET_TRUST.new"; mv -f "$NET_TRUST.new" "$NET_TRUST"
  trust_apply
  info "$(L "Trusted: $mac${label:+ ($label)}" "已标为可信：$mac${label:+（${label}）}")"
}
cmd_untrust() {
  need_root
  local mac=${1:-}
  [[ -r $NET_TRUST ]] || { info "$(L "No trusted networks" "没有可信网络")"; return 0; }
  lock_take 30 || die "$(L "Another Airtight command is changing the rules; try again" "另一个 Airtight 命令正在修改规则，请稍后再试")"
  if [[ $mac == --all ]]; then : > "$NET_TRUST"
  else
    [[ -n $mac ]] || mac=$(current_net)
    mac=${mac,,}
    [[ $mac =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die "$(L "Give a MAC address, or --all" "请提供 MAC 地址，或 --all")"
    awk -v m="$mac" '$1 != m' "$NET_TRUST" > "$NET_TRUST.new"; chmod 644 "$NET_TRUST.new"; mv -f "$NET_TRUST.new" "$NET_TRUST"
  fi
  trust_apply
  info "$(L "Removed" "已移除")"
}
# With protection on in trusted-LAN mode, load the rule set the list now calls for. Caller holds the lock.
trust_apply() {
  if [[ -e $STATE_DIR/active && -s $VARIANT_SUM ]] && command -v nft >/dev/null; then
    switch_profile >/dev/null || note "$(L "The rules for this network could not be loaded; the previous rules stay" "当前网络对应的规则无法加载，保留原规则")"
  fi
  lock_drop
}
cmd_networks() {
  local mac; mac=$(current_net)
  info "$(L "This network: ${mac:-unknown}$(net_trusted && echo " (trusted)")" "当前网络：${mac:-未知}$(net_trusted && echo "（可信）")")"
  if [[ -s $NET_TRUST ]]; then cat "$NET_TRUST"; else info "$(L "No trusted networks" "没有可信网络")"; fi
  [[ -s $PROFILE_FILE ]] && info "$(L "LAN now: " "局域网当前：")$(cat "$PROFILE_FILE")"
  return 0
}

cmd_render() {
  local -a flags=() addrs=(); local a
  for a in "$@"; do if [[ $a == --* ]]; then flags+=("$a"); else addrs+=("$a"); fi; done
  parse_flags ${flags[@]+"${flags[@]}"}
  TUN_NAMES=("${TUN_ANY[@]}")
  render_ruleset ${addrs[@]+"${addrs[@]}"}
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
  core-tun)  shift; core_tun "$@" ;;                             # preview: the TUN that up will pin to
  landings)  shift; landing_addrs "$@" ;;
  boot-dns)  shift; load_boot "$@"; printf '%s\n' "${BOOTSTRAP_V4[@]}" ;;
  nodes)     shift; collect_nodes "$@" ;;                    # preview: first-hop addresses that will be allowed
  render)    shift; cmd_render "$@" ;;                          # debug: print the rules only
  *) usage; exit 1 ;;
esac
