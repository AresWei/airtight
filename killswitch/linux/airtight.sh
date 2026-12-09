#!/usr/bin/env bash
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
#   sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
#   sudo ./airtight.sh up --config FILE [--config FILE ...] [--nodes nodes.txt]
#        options: --tun NAME  --no-lan  --allow-lan-dns  --no-forward  --no-core-direct
#   sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
#   sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
#   sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
#   sudo ./airtight.sh refresh | down | status
#   sudo ./airtight.sh install | uninstall     protect from boot with systemd
#
# Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
# ==============================================================================
set -euo pipefail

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
UNIT="/etc/systemd/system/airtight-killswitch.service"

# Chinese DoH used to resolve node domains (matches proxy-server-nameserver in the generated configs)
BOOTSTRAP_V4=(223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29)
TUN_NAMES=("Meta" "Mihomo" "mihomo" "tun*" "utun*" "clash*" "sing-box*")
LAN_V4=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255/32)
LAN_V6=(fe80::/10 fc00::/7 ff00::/8)
# Common mihomo-family core process names (Clash Verge Rev / Clash Party / FlClash / plain mihomo …)
CORE_RE='^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore|FlClashCor)$'

OPT_LAN=yes OPT_LAN_DNS=no OPT_FORWARD=yes OPT_CORE=yes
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
  sudo ./airtight.sh up --config auto        自动从运行中的内核读取配置（推荐）
  sudo ./airtight.sh up --config FILE [--config FILE ...] [--nodes nodes.txt]
       选项：--tun NAME  --no-lan  --allow-lan-dns  --no-forward  --no-core-direct
  sudo ./airtight.sh nodes --config auto     预览将被放行的第一跳地址
  sudo ./airtight.sh boot-dns --config auto  预览将被放行的引导 DNS（从配置中读取）
  sudo ./airtight.sh pause 120               临时放行 120 秒（Wi-Fi 认证页），到时或 Ctrl-C 自动恢复
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     systemd 开机兜底（早于代理启动）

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
  sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
  sudo ./airtight.sh up --config FILE [--config FILE ...] [--nodes nodes.txt]
       options: --tun NAME  --no-lan  --allow-lan-dns  --no-forward  --no-core-direct
  sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
  sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
  sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     protect from boot with systemd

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

# extract_servers first|landing file...
extract_servers() {
  local mode=$1 f; shift
  for f in "$@"; do
    [[ -r $f ]] || die "$(L "Cannot read config: $f" "无法读取配置：$f")"
    awk -v mode="$mode" "$AWK_PROG" "$f"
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

core_args() {  # pid → prints "dir<TAB>file"
  local -a argv; local dir="" file="" i
  mapfile -d '' -t argv < "/proc/$1/cmdline" 2>/dev/null || return 0
  for ((i = 0; i < ${#argv[@]}; i++)); do
    case ${argv[i]} in
      -d) dir=${argv[i+1]:-} ;;
      -f) file=${argv[i+1]:-} ;;
    esac
  done
  [[ -z $dir ]] && dir=$(readlink "/proc/$1/cwd" 2>/dev/null || true)
  [[ -n $file && $file != /* && -n $dir ]] && file="$dir/$file"
  [[ -z $file && -n $dir && -r $dir/config.yaml ]] && file="$dir/config.yaml"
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
    /etc/mihomo /etc/clash /opt/mihomo
}

# Print the configs found automatically (running core first, then known directories)
auto_configs() {
  local pid comm dir file found=""
  while read -r pid comm; do
    IFS=$'\t' read -r dir file < <(core_args "$pid")
    [[ -n $file && -r $file ]] && { echo "$file"; found=1; }
    [[ -n $dir && -d $dir ]] && find "$dir" -maxdepth 3 -name '*.yaml' -size -20M \
      -exec grep -l '^proxies:' {} + 2>/dev/null && found=1
  done < <(core_processes)
  if [[ -z $found ]]; then
    while read -r dir; do
      [[ -d $dir ]] && find "$dir" -maxdepth 3 -name '*.yaml' -size -20M -exec grep -l '^proxies:' {} + 2>/dev/null
    done < <(known_dirs)
  fi
  return 0
}

# Bootstrap DNS from the config: IPv4 addresses under dns.default-nameserver and
# dns.proxy-server-nameserver. These resolve node domains before the proxy is up.
extract_boot() {
  awk '
    /^[^ \t#]/ { indns = ($0 ~ /^dns:[ \t]*$/); key = 0; next }
    !indns { next }
    /^  [A-Za-z-]+:/ { key = ($0 ~ /^  (default-nameserver|proxy-server-nameserver):/) }
    key { s = $0; while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) { print substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH) } }
  ' "$@" | sort -u
}

# routing-mark values set in the configs (top-level key)
extract_marks() {
  awk '/^routing-mark:[ \t]*[0-9xXa-fA-F]+/ { sub(/^routing-mark:[ \t]*/, ""); sub(/[ \t#].*$/, ""); print }' "$@" | sort -u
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
    echo "    ip daddr @boot4 tcp dport { 53, 443 } accept"
    echo "    ip daddr @boot4 udp dport 53 accept"
    echo "    limit rate 10/minute log prefix \"airtight-$chain-drop: \" level info"
    echo "    counter drop"
    echo "  }"
  done
  echo "}"
}

apply_ruleset() {
  local tmp; tmp=$(mktemp)
  render_ruleset "$@" > "$tmp"
  nft -c -f "$tmp" || { rm -f "$tmp"; die "$(L "Rule check failed" "规则校验失败")"; }
  # One transaction: the old table is swapped for the new one at once, so a refresh never leaves a moment
  # with no rules ("add" makes the delete safe when the table doesn't exist yet).
  { echo "add table inet $TABLE"; echo "delete table inet $TABLE"; cat "$tmp"; } > "$tmp.swap"
  nft -f "$tmp.swap"; rm -f "$tmp" "$tmp.swap"
}

# Parse flags (--config/--nodes are collected as-is into the PASS array)
PASS=()
need_val() { [[ $# -ge 2 ]] || die "$(L "$1 needs a value" "$1 需要一个参数")"; }
parse_flags() {
  PASS=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes) need_val "$@"; PASS+=("$1" "$2"); shift 2 ;;
      --tun) need_val "$@"; TUN_NAMES+=("$2"); PASS+=("$1" "$2"); shift 2 ;;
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
  local -a saved; eval "saved=($(cat "$ARGS_FILE"))"
  parse_flags "${saved[@]}"
}

# ------------------------------------------------------------------ commands
cmd_up() {
  need_root; need_nft
  parse_flags "$@"
  local -a pass=("${PASS[@]}")
  printf '%s\n' "${pass[@]}" | grep -qE '^--(config|nodes)$' || die "$(L "Give at least --config (auto works) or --nodes" "至少提供 --config（可用 auto）或 --nodes")"

  local -a addrs
  mapfile -t addrs < <(collect_nodes "${pass[@]}")
  [[ ${#addrs[@]} -gt 0 ]] || die "$(L "No first-hop node address resolved; refusing to turn on (the proxy itself would be blocked)" "没有解析到任何第一跳节点地址，拒绝启用（否则代理也会被挡住）")"

  load_boot "${pass[@]}"
  mkdir -p "$STATE_DIR"
  printf '%q ' "${pass[@]}" > "$ARGS_FILE"
  printf '%s\n' "${addrs[@]}" > "$NODES_CACHE"
  printf '%s\n' "${BOOTSTRAP_V4[@]}" > "$BOOT_CACHE"
  printf '%s\n' "${CORE_MARKS[@]}" > "$MARKS_CACHE"
  mapfile -t LAND_ADDRS < <(landing_addrs "${pass[@]}")
  printf '%s\n' ${LAND_ADDRS[@]+"${LAND_ADDRS[@]}"} > "$LAND_CACHE"
  apply_ruleset "${addrs[@]}"
  mark_active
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
  if nft list table inet "$TABLE" >/dev/null 2>&1; then
    nft delete table inet "$TABLE"; rm -f "$STATE_DIR/active"; info "$(L "Off. Your network is back to normal" "已关闭，网络恢复正常")"
  else
    info "$(L "Not on" "未启用")"
  fi
}

cmd_pause() {
  need_root; need_nft
  local secs=${1:-120}
  [[ $secs =~ ^[0-9]+$ ]] || die "$(L "pause needs a number of seconds" "pause 需要秒数")"
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  trap 'cmd_boot >/dev/null; info "$(L "Protection restored" "已恢复防护")"' EXIT INT TERM
  cmd_down >/dev/null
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
  [[ $found == 1 ]] || echo "  $(L "None found (supported: Clash Verge Rev / Clash Party / FlClash / plain mihomo)" "未发现（支持：Clash Verge Rev / Clash Party / FlClash / 裸 mihomo）")"
  echo "== $(L "TUN adapter" "TUN 网卡")"
  ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(Meta|Mihomo|mihomo|tun|utun|clash|sing-box)' \
    | sed 's/^/  /' || echo "  $(L "None found (turn on TUN mode in your client)" "未发现（请在客户端中开启 TUN 模式）")"
  echo "== $(L "Configs that --config auto will use" "可用于 --config auto 的配置")"
  auto_configs | sort -u | sed 's/^/  /'
  echo "== $(L "Suggested command" "建议命令")"
  echo "  sudo $0 up --config auto"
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
    warn_ "$(L "System DNS points at the LAN ($lan_dns): those queries skip the TUN, which is a leak. Airtight blocks them, so lookups will fail. Set system DNS to a public address (such as 1.1.1.1); the TUN hijacks it and hands it to the core" "系统 DNS 指向局域网（$lan_dns）：这类查询走局域网路由、绕过 TUN，本身就是泄漏。Airtight 会封锁它们（解析将失败）——请把系统 DNS 改为公网地址（如 223.5.5.5），它会被 TUN 劫持交给内核")"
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
    [[ -r $cf ]] && grep -qE ',DIRECT' "$cf" || continue
    if grep -qE '^routing-mark:' "$cf"; then
      pass_ "$(L "The config sets routing-mark, so the core's direct connections keep working with the kill switch on" "配置设置了 routing-mark，kill switch 开启时内核的直连仍可用")"
    else
      warn_ "$(L "$cf has DIRECT rules but no routing-mark: while the kill switch is on, those direct connections (such as your own country's sites) are blocked. Add routing-mark: 6666 (Airtight's generated configs already have it)" "$cf 含有 DIRECT 规则但没有 routing-mark：kill switch 开启时，这些直连（例如本国网站）会被拦截。请加上 routing-mark: 6666（Airtight 生成的配置已包含）")"
    fi
  done < <(auto_configs | sort -u)
  echo "== $(L "Result: $ok OK, $warn to look at" "结果：$ok 项正常，$warn 项需要注意")"
}

cmd_install() {
  need_root
  [[ -r $NODES_CACHE ]] || die "$(L "Run up once first to build the node cache" "请先执行一次 up，生成节点缓存")"
  install -m 0755 "$(readlink -f "$0")" /usr/local/sbin/airtight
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
  rm -f "$UNIT" /usr/local/sbin/airtight
  systemctl daemon-reload
  info "$(L "Service removed (if rules are still active, run down)" "已卸载服务（当前规则如仍在，请执行 down）")"
}

cmd_render() {
  local -a flags=() addrs=(); local a
  for a in "$@"; do if [[ $a == --* ]]; then flags+=("$a"); else addrs+=("$a"); fi; done
  parse_flags ${flags[@]+"${flags[@]}"}
  render_ruleset ${addrs[@]+"${addrs[@]}"}
}

case ${1:-} in
  up)        shift; cmd_up "$@" ;;
  refresh)   cmd_refresh ;;
  boot)      cmd_boot ;;
  down)      cmd_down ;;
  pause)     shift; cmd_pause "${1:-120}" ;;
  status)    cmd_status ;;
  detect)    cmd_detect ;;
  doctor)    cmd_doctor ;;
  install)   cmd_install ;;
  uninstall) cmd_uninstall ;;
  landings)  shift; landing_addrs "$@" ;;
  boot-dns)  shift; load_boot "$@"; printf '%s\n' "${BOOTSTRAP_V4[@]}" ;;
  nodes)     shift; collect_nodes "$@" ;;                    # preview: first-hop addresses that will be allowed
  render)    shift; cmd_render "$@" ;;                          # debug: print the rules only
  *) usage; exit 1 ;;
esac
