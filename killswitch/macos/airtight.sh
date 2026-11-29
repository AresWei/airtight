#!/usr/bin/env bash
# ==============================================================================
# Airtight kill switch · macOS (pf)
#
# 模型与 Linux 相同：物理网卡出站白名单。只放行 utun / 局域网 / 节点 / 引导 DNS，
# 代理进程被杀后 utun 消失 → 全部断网。
#
# 规则以锚点 com.apple/250.Airtight 加载，不改动 /etc/pf.conf。
#
# 用法：
#   sudo ./airtight.sh up --config ~/.config/mihomo/config.yaml [--nodes nodes.txt] [--no-lan]
#   sudo ./airtight.sh refresh | down | status
#
# 注意：macOS 重启后 pf 锚点不会自动恢复；需要开机兜底时，
#       执行 `sudo ./airtight.sh install` 安装 LaunchDaemon。
# ==============================================================================
set -euo pipefail

ANCHOR="com.apple/250.Airtight"
STATE_DIR="/Library/Application Support/Airtight"
ARGS_FILE="$STATE_DIR/macos.args"
NODES_CACHE="$STATE_DIR/nodes.resolved"
TOKEN_FILE="$STATE_DIR/pf.token"
PLIST="/Library/LaunchDaemons/dev.airtight.killswitch.plist"

BOOTSTRAP_V4=(223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29)
LAN=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255 fe80::/10 fc00::/7 ff00::/8)

die()  { echo "airtight: $*" >&2; exit 1; }
info() { echo "airtight: $*"; }
note() { echo "airtight: $*" >&2; }
is_ip_any() { is_ip "$1"; }
need_root() { [[ $EUID -eq 0 ]] || die "需要 root 权限（sudo）"; }

is_ip() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ || $1 == *:* ]]; }

# 解析 proxies 列表：按条目拆分，区分「第一跳」与「落地」（带 dialer-proxy 的节点）
# 落地节点只能经由链路访问，绝不放行直连 —— 否则配置失误时会暴露真实 IP 给落地服务商
AWK_PROG=$(cat <<'AWK'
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
)

# extract_servers first|landing file...
extract_servers() {
  local mode=$1 f; shift
  for f in "$@"; do
    [[ -r $f ]] || die "无法读取配置：$f"
    awk -v mode="$mode" "$AWK_PROG" "$f"
  done
}

resolve_host() {
  local h=$1
  if is_ip "$h"; then echo "$h"; return; fi
  { dig +short A "$h"; dig +short AAAA "$h"; } 2>/dev/null | grep -E '^[0-9a-fA-F:.]+$' | grep -E '[.:]' || true
}

collect_nodes() {
  local -a configs=(); local nodes_file="" line
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config) configs+=("$2"); shift 2 ;;
      --nodes)  nodes_file=$2; shift 2 ;;
      *) shift ;;
    esac
  done
  local first land
  first=$({
    [[ ${#configs[@]} -gt 0 ]] && extract_servers first "${configs[@]}"
    if [[ -n $nodes_file ]]; then
      [[ -r $nodes_file ]] || die "无法读取节点列表：$nodes_file"
      grep -vE '^[[:space:]]*(#|$)' "$nodes_file"
    fi
  } | sort -u | while read -r line; do resolve_host "$line"; done | sort -u)
  land=""
  if [[ ${#configs[@]} -gt 0 ]]; then
    local hosts; hosts=$(extract_servers landing "${configs[@]}" | sort -u)
    if [[ -n $hosts ]]; then
      while read -r line; do
        is_ip_any "$line" || note "警告：落地节点 $line 使用域名，解析会经过本地 DNS（建议改写为 IP）"
      done <<< "$hosts"
      land=$(while read -r line; do resolve_host "$line"; done <<< "$hosts" | sort -u)
      note "识别到 $(grep -c . <<< "$land") 个落地地址（链式代理）：只放行第一跳，落地不允许直连"
    fi
  fi
  if [[ -n $land ]]; then
    local both; both=$(comm -12 <(echo "$first") <(echo "$land"))
    [[ -n $both ]] && note "警告：以下地址同时是第一跳与落地，已按落地处理（不放行）：$(echo "$both" | tr '\n' ' ')"
    comm -23 <(echo "$first") <(echo "$land") | grep . || true
  else
    echo "$first" | grep . || true
  fi
}

render_rules() {
  local allow_lan=$1; shift
  echo "table <airtight_nodes> persist { $* }"
  echo "table <airtight_boot> persist { ${BOOTSTRAP_V4[*]} }"
  [[ $allow_lan == yes ]] && echo "table <airtight_lan> persist { ${LAN[*]} }"
  echo "set skip on lo0"
  echo "pass in all keep state                      # 入站连接的回包"
  echo "pass out quick on utun all keep state       # utun 接口组：所有 TUN"
  [[ $allow_lan == yes ]] && echo "pass out quick to <airtight_lan> keep state"
  echo "pass out quick proto udp from any port 68 to any port 67"
  echo "pass out quick to <airtight_nodes> keep state"
  echo "pass out quick proto { tcp udp } to <airtight_boot> port { 53 443 } keep state"
  echo "block drop out log quick all"
}

ensure_pf_main() {
  # 确保主规则集包含 com.apple/* 锚点（macOS 默认 /etc/pf.conf 自带）
  if ! pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
    pfctl -q -f /etc/pf.conf
  fi
}

apply_rules() {
  local allow_lan=$1; shift
  local tmp; tmp=$(mktemp)
  render_rules "$allow_lan" "$@" > "$tmp"
  pfctl -nf "$tmp" -a "$ANCHOR" || { rm -f "$tmp"; die "规则校验失败"; }
  ensure_pf_main
  pfctl -q -a "$ANCHOR" -f "$tmp"; rm -f "$tmp"
  if [[ ! -s $TOKEN_FILE ]]; then
    pfctl -E 2>&1 | awk '/Token/{print $3}' > "$TOKEN_FILE"
  fi
}

cmd_up() {
  need_root
  local allow_lan=yes; local -a pass=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes) pass+=("$1" "$2"); shift 2 ;;
      --no-lan) allow_lan=no; pass+=("$1"); shift ;;
      *) die "未知参数：$1" ;;
    esac
  done
  [[ ${#pass[@]} -gt 0 ]] || die "至少提供 --config 或 --nodes"
  local -a addrs=(); while IFS= read -r l; do addrs+=("$l"); done < <(collect_nodes "${pass[@]}")
  [[ ${#addrs[@]} -gt 0 ]] || die "没有解析到任何节点地址，拒绝启用"
  mkdir -p "$STATE_DIR"
  printf '%q ' "${pass[@]}" > "$ARGS_FILE"
  printf '%s\n' "${addrs[@]}" > "$NODES_CACHE"
  apply_rules "$allow_lan" "${addrs[@]}"
  info "已启用：放行 ${#addrs[@]} 个节点地址，其余流量必须经过 utun"
}

cmd_refresh() {
  [[ -r $ARGS_FILE ]] || die "没有历史参数，请先执行 up"
  local -a saved; eval "saved=($(cat "$ARGS_FILE"))"
  cmd_up "${saved[@]}"
}

cmd_boot() {
  need_root
  [[ -r $NODES_CACHE ]] || die "无节点缓存，请先执行 up"
  local allow_lan=yes
  [[ -r $ARGS_FILE ]] && grep -q -- '--no-lan' "$ARGS_FILE" && allow_lan=no
  rm -f "$TOKEN_FILE"
  local -a addrs=(); while IFS= read -r l; do addrs+=("$l"); done < "$NODES_CACHE"
  apply_rules "$allow_lan" "${addrs[@]}"
  info "开机兜底已生效"
}

cmd_down() {
  need_root
  pfctl -q -a "$ANCHOR" -F all 2>/dev/null || true
  if [[ -s $TOKEN_FILE ]]; then pfctl -q -X "$(cat "$TOKEN_FILE")" 2>/dev/null || true; fi
  rm -f "$TOKEN_FILE"
  info "已关闭，网络恢复正常"
}

cmd_status() {
  need_root
  if pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q block; then
    info "状态：已启用"; pfctl -a "$ANCHOR" -vsr 2>/dev/null | grep -A1 '^block' || true
  else
    info "状态：未启用"
  fi
}

cmd_install() {
  need_root
  [[ -r $NODES_CACHE ]] || die "请先执行一次 up"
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
  info "已安装 LaunchDaemon：开机即阻断非 utun 出站"
}

cmd_uninstall() {
  need_root
  launchctl bootout system "$PLIST" 2>/dev/null || launchctl unload -w "$PLIST" 2>/dev/null || true
  rm -f "$PLIST" /usr/local/sbin/airtight
  info "已卸载（当前规则如仍在，请执行 down）"
}

case ${1:-} in
  up)        shift; cmd_up "$@" ;;
  refresh)   cmd_refresh ;;
  boot)      cmd_boot ;;
  down)      cmd_down ;;
  status)    cmd_status ;;
  install)   cmd_install ;;
  uninstall) cmd_uninstall ;;
  nodes)     shift; collect_nodes "$@" ;;      # 预览：将被放行的第一跳地址
  render)    shift; render_rules yes "$@" ;;
  *) sed -n '2,17p' "$0"; exit 1 ;;
esac
