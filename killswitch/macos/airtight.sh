#!/usr/bin/env bash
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
#   sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
#   sudo ./airtight.sh up --config FILE [--nodes nodes.txt] [--no-lan] [--allow-lan-dns] [--no-core-direct]
#   sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
#   sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
#   sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
#   sudo ./airtight.sh refresh | down | status
#   sudo ./airtight.sh install | uninstall     protect from boot with a LaunchDaemon
#
# Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
# ==============================================================================
set -euo pipefail

ANCHOR="com.apple/250.Airtight"
STATE_DIR="/Library/Application Support/Airtight"
ARGS_FILE="$STATE_DIR/macos.args"

# A world-readable marker, so the desktop app can show on/off without administrator rights
mark_active() { mkdir -p "$STATE_DIR"; chmod 755 "$STATE_DIR" 2>/dev/null || true; date -u +%Y-%m-%dT%H:%M:%SZ > "$STATE_DIR/active"; chmod 644 "$STATE_DIR/active"; }
NODES_CACHE="$STATE_DIR/nodes.resolved"
BOOT_CACHE="$STATE_DIR/boot.resolved"
LAND_CACHE="$STATE_DIR/landings.resolved"
LAND_ADDRS=()
TOKEN_FILE="$STATE_DIR/pf.token"
PLIST="/Library/LaunchDaemons/dev.airtight.killswitch.plist"

BOOTSTRAP_V4=(223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29)
LAN=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255 fe80::/10 fc00::/7 ff00::/8)
CORE_RE='^(mihomo|mihomo-alpha|verge-mihomo|verge-mihomo-alpha|clash|clash-meta|FlClashCore)$'

OPT_LAN=yes OPT_LAN_DNS=no OPT_CORE=yes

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
  sudo ./airtight.sh up --config auto        自动从运行中的内核读取配置（推荐）
  sudo ./airtight.sh up --config FILE [--nodes nodes.txt] [--no-lan] [--allow-lan-dns] [--no-core-direct]
  sudo ./airtight.sh nodes --config auto     预览将被放行的第一跳地址
  sudo ./airtight.sh boot-dns --config auto  预览将被放行的引导 DNS（从配置中读取）
  sudo ./airtight.sh pause 120               临时放行（Wi-Fi 认证页），到时或 Ctrl-C 自动恢复
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     LaunchDaemon 开机兜底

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
  sudo ./airtight.sh up --config auto        read the config from the running core (recommended)
  sudo ./airtight.sh up --config FILE [--nodes nodes.txt] [--no-lan] [--allow-lan-dns] [--no-core-direct]
  sudo ./airtight.sh nodes --config auto     preview the first-hop addresses to allow
  sudo ./airtight.sh boot-dns --config auto  preview the bootstrap DNS servers to allow (read from the config)
  sudo ./airtight.sh pause 120               allow direct traffic for 120 s (Wi-Fi sign-in), then restore
  sudo ./airtight.sh refresh | down | status
  sudo ./airtight.sh install | uninstall     protect from boot with a LaunchDaemon

Language: English by default; Chinese when AIRTIGHT_LANG=zh or the locale is zh_*.
EOF
  fi
}

die()  { echo "airtight: $*" >&2; exit 1; }
info() { echo "airtight: $*"; }
note() { echo "airtight: $*" >&2; }
need_root() { [[ $EUID -eq 0 ]] || die "$(L "Root privileges required (run with sudo)" "需要 root 权限（sudo）")"; }

is_ip() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ || $1 == *:* ]]; }
is_ip_any() { is_ip "$1"; }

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

extract_servers() {
  local mode=$1 f; shift
  for f in "$@"; do
    [[ -r $f ]] || die "$(L "Cannot read config: $f" "无法读取配置：$f")"
    awk -v mode="$mode" "$AWK_PROG" "$f"
  done
}

resolve_host() {
  local h=$1
  if is_ip "$h"; then echo "$h"; return; fi
  { dig +short A "$h"; dig +short AAAA "$h"; } 2>/dev/null | grep -E '^[0-9a-fA-F:.]+$' | grep -E '[.:]' || true
}

# ------------------------------------------------------------------ client detection
core_processes() {  # prints "pid name"
  ps -axo pid=,comm= 2>/dev/null | while read -r pid path; do
    local name=${path##*/}
    [[ $name =~ $CORE_RE ]] && echo "$pid $name"
  done
  return 0
}

core_args() {  # pid → "dir<TAB>file" (paths may contain spaces, e.g. Application Support)
  local args dir="" file="" re_d=' -d (.*)' re_f=' -f (.*)'
  args=$(ps -o args= -p "$1" 2>/dev/null) || return 0
  if [[ $args =~ $re_d ]]; then dir=${BASH_REMATCH[1]}; dir=${dir%% -[a-zA-Z]*}; fi
  if [[ $args =~ $re_f ]]; then file=${BASH_REMATCH[1]}; file=${file%% -[a-zA-Z]*}; fi
  [[ -z $dir ]] && dir=$(lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -1)
  [[ -n $file && $file != /* && -n $dir ]] && file="$dir/$file"
  [[ -z $file && -n $dir && -r $dir/config.yaml ]] && file="$dir/config.yaml"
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
    "$h/.config/mihomo" "$h/.config/clash"
}

yaml_with_proxies() {  # dir → yaml files that contain proxies
  find "$1" -maxdepth 3 -name '*.yaml' -size -20M -exec grep -l '^proxies:' {} + 2>/dev/null || true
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
# dns.proxy-server-nameserver. These resolve node domains before the proxy is up.
extract_boot() {
  awk '
    /^[^ \t#]/ { indns = ($0 ~ /^dns:[ \t]*$/); key = 0; next }
    !indns { next }
    /^  [A-Za-z-]+:/ { key = ($0 ~ /^  (default-nameserver|proxy-server-nameserver):/) }
    key { s = $0; while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) { print substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH) } }
  ' "$@" | sort -u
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

# ------------------------------------------------------------------ rules
render_rules() {
  echo "table <airtight_nodes> persist { $* }"
  echo "table <airtight_boot> persist { ${BOOTSTRAP_V4[*]} }"
  echo "table <airtight_lan> persist { ${LAN[*]} }"
  echo "table <airtight_land> persist { ${LAND_ADDRS[*]+${LAND_ADDRS[*]}} }"
  # "set skip" is a global option that pf ignores inside an anchor, so loopback needs its own pass rule:
  # without it the local proxy port (127.0.0.1:7890, system proxy mode) and the controller API are blocked.
  echo "pass quick on lo0 all                       # loopback: local proxy ports and the controller API"
  echo "pass in all keep state                      # replies to inbound connections"
  echo "pass out quick on utun all keep state       # utun interface group: every TUN"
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
  echo "pass out quick proto { tcp udp } to <airtight_boot> port { 53 443 } keep state"
  echo "block drop out log quick all"
}

ensure_pf_main() {
  if ! pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
    pfctl -q -f /etc/pf.conf
  fi
}

apply_rules() {
  local tmp; tmp=$(mktemp)
  render_rules "$@" > "$tmp"
  pfctl -nf "$tmp" -a "$ANCHOR" || { rm -f "$tmp"; die "$(L "Rule check failed" "规则校验失败")"; }
  ensure_pf_main
  pfctl -q -a "$ANCHOR" -f "$tmp"; rm -f "$tmp"
  if [[ ! -s $TOKEN_FILE ]]; then
    pfctl -E 2>&1 | awk '/Token/{print $3}' > "$TOKEN_FILE"
  fi
}

PASS=()
need_val() { [[ $# -ge 2 ]] || die "$(L "$1 needs a value" "$1 需要一个参数")"; }
parse_flags() {
  PASS=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes) need_val "$@"; PASS+=("$1" "$2"); shift 2 ;;
      --no-lan) OPT_LAN=no; PASS+=("$1"); shift ;;
      --allow-lan-dns) OPT_LAN_DNS=yes; PASS+=("$1"); shift ;;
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
  need_root
  parse_flags "$@"
  [[ ${#PASS[@]} -gt 0 ]] || die "$(L "Give at least --config (auto works) or --nodes" "至少提供 --config（可用 auto）或 --nodes")"
  local -a pass=("${PASS[@]}")
  local -a addrs=(); local l
  while IFS= read -r l; do addrs+=("$l"); done < <(collect_nodes "${pass[@]}")
  [[ ${#addrs[@]} -gt 0 ]] || die "$(L "No first-hop node address resolved; refusing to turn on (the proxy itself would be blocked)" "没有解析到任何第一跳节点地址，拒绝启用")"
  load_boot "${pass[@]}"
  mkdir -p "$STATE_DIR"
  printf '%q ' "${pass[@]}" > "$ARGS_FILE"
  printf '%s\n' "${addrs[@]}" > "$NODES_CACHE"
  printf '%s\n' "${BOOTSTRAP_V4[@]}" > "$BOOT_CACHE"
  LAND_ADDRS=(); while IFS= read -r l; do [[ -n $l ]] && LAND_ADDRS+=("$l"); done < <(landing_addrs "${pass[@]}")
  printf '%s\n' ${LAND_ADDRS[@]+"${LAND_ADDRS[@]}"} > "$LAND_CACHE"
  apply_rules "${addrs[@]}"
  mark_active
  info "$(L "On: ${#addrs[@]} first-hop addresses allowed; LAN DNS $([[ $OPT_LAN_DNS == yes ]] && echo allowed || echo blocked)" "已启用：放行 ${#addrs[@]} 个第一跳地址；局域网 DNS $([[ $OPT_LAN_DNS == yes ]] && echo 放行 || echo 封锁)")"
}

cmd_refresh() {
  [[ -r $ARGS_FILE ]] || die "$(L "No saved options: run up first" "没有历史参数，请先执行 up")"
  local -a saved; eval "saved=($(cat "$ARGS_FILE"))"
  cmd_up "${saved[@]}"
}

cmd_boot() {
  need_root
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  load_saved_flags
  if [[ -s $LAND_CACHE ]]; then
    LAND_ADDRS=(); while IFS= read -r l; do [[ -n $l ]] && LAND_ADDRS+=("$l"); done < "$LAND_CACHE"
  fi
  if [[ -s $BOOT_CACHE ]]; then
    BOOTSTRAP_V4=(); while IFS= read -r l; do [[ -n $l ]] && BOOTSTRAP_V4+=("$l"); done < "$BOOT_CACHE"
  fi
  local -a addrs=(); local l
  while IFS= read -r l; do addrs+=("$l"); done < "$NODES_CACHE"
  apply_rules "${addrs[@]}"
  info "$(L "Boot rules active (${#addrs[@]} first-hop addresses)" "兜底规则已生效（${#addrs[@]} 个第一跳地址）")"
}

cmd_down() {
  need_root
  pfctl -q -a "$ANCHOR" -F all 2>/dev/null || true
  if [[ -s $TOKEN_FILE ]]; then pfctl -q -X "$(cat "$TOKEN_FILE")" 2>/dev/null || true; fi
  rm -f "$TOKEN_FILE" "$STATE_DIR/active"
  info "$(L "Off. Your network is back to normal" "已关闭，网络恢复正常")"
}

cmd_pause() {
  need_root
  local secs=${1:-120}
  [[ $secs =~ ^[0-9]+$ ]] || die "$(L "pause needs a number of seconds" "pause 需要秒数")"
  [[ -r $NODES_CACHE ]] || die "$(L "No node cache: run up first" "无节点缓存，请先执行 up")"
  trap 'cmd_boot >/dev/null; info "$(L "Protection restored" "已恢复防护")"' EXIT INT TERM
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
}

cmd_detect() {
  local found=0 pid name dir file
  echo "== $(L "Running core" "运行中的内核")"
  while read -r pid name; do
    found=1
    IFS=$'\t' read -r dir file < <(core_args "$pid")
    echo "  $name (pid $pid)"; echo "    $(L "Working dir: " "工作目录：")${dir:-?}"; echo "    $(L "Config file: " "配置文件：")${file:-?}"
  done < <(core_processes)
  [[ $found == 1 ]] || echo "  $(L "None found (supported: Clash Verge Rev / Clash Party / FlClash / plain mihomo)" "未发现（支持：Clash Verge Rev / Clash Party / FlClash / 裸 mihomo）")"
  echo "== $(L "utun adapters (including the system's own; there may be several)" "utun 网卡（含系统自带的 utun，可能有多个）")"
  ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^utun' | sed 's/^/  /' || echo "  $(L "None found" "未发现")"
  echo "== $(L "Configs that --config auto will use" "可用于 --config auto 的配置")"
  auto_configs | sort -u | sed 's/^/  /'
  echo "== $(L "Suggested command" "建议命令")"
  echo "  sudo $0 up --config auto"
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
    warn_ "$(L "System DNS points at the LAN ($lan_dns): those queries skip the TUN. Airtight blocks them, so lookups will fail. Set a public address (such as 1.1.1.1) in System Settings → Network → Details → DNS, or turn on your client's option to set DNS automatically with TUN" "系统 DNS 指向局域网（$lan_dns）：这类查询绕过 TUN。Airtight 会封锁它们（解析将失败）——请在「系统设置 → 网络 → 详细信息 → DNS」改为公网地址（如 223.5.5.5），或开启客户端的「TUN 时自动设置 DNS」")"
  else pass_ "$(L "System DNS does not point at the LAN" "系统 DNS 不指向局域网")"; fi
  local v6=""
  while read -r svc; do
    networksetup -getinfo "$svc" 2>/dev/null | grep -q '^IPv6: Automatic' && v6+="$svc "
  done < <(networksetup -listallnetworkservices 2>/dev/null | tail -n +2)
  if [[ -n $v6 ]]; then
    warn_ "$(L "IPv6 is set to Automatic on: $v6. Before the kill switch is on, IPv6 may go direct (with it on, it is blocked). You can set IPv6 to Link-local only in Network settings" "这些网络服务开启了 IPv6 自动配置：$v6。kill switch 启用前 IPv6 可能直连（启用后会被拦截）；可在网络设置中将 IPv6 设为「仅本地链接」")"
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

cmd_render() {
  local -a flags=() addrs=(); local a
  for a in "$@"; do if [[ $a == --* ]]; then flags+=("$a"); else addrs+=("$a"); fi; done
  parse_flags ${flags[@]+"${flags[@]}"}
  render_rules ${addrs[@]+"${addrs[@]}"}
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
  nodes)     shift; collect_nodes "$@" ;;
  render)    shift; cmd_render "$@" ;;                          # debug: print the rules only
  *) usage; exit 1 ;;
esac
