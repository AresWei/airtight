#!/usr/bin/env bash
# ==============================================================================
# Airtight kill switch · Linux (nftables)
#
# 模型：物理网卡出站白名单。
#   只有「局域网 / 节点服务器 / 引导 DNS」可以直接从物理网卡出去，
#   其余一切流量必须经过 TUN。代理进程一旦被杀，TUN 消失 → 全部断网，而不是直连。
#
# 用法：
#   sudo ./airtight.sh up --config ~/.config/mihomo/config.yaml [--config providers/a.yaml ...]
#                         [--nodes nodes.txt] [--tun NAME] [--no-lan]
#   sudo ./airtight.sh refresh        # 用上次的参数重新解析节点（机场换 IP 后）
#   sudo ./airtight.sh down
#   sudo ./airtight.sh status
#   sudo ./airtight.sh install        # 安装 systemd 服务，开机即生效（早于代理启动）
#   sudo ./airtight.sh uninstall
# ==============================================================================
set -euo pipefail

TABLE="airtight"
STATE_DIR="/etc/airtight"
ARGS_FILE="$STATE_DIR/linux.args"
NODES_CACHE="$STATE_DIR/nodes.resolved"
UNIT="/etc/systemd/system/airtight-killswitch.service"

# 用于解析节点域名的国内 DoH（与 config/mihomo-airtight.yaml 的 proxy-server-nameserver 对应）
BOOTSTRAP_V4=(223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53 119.29.29.29)
TUN_NAMES=("Meta" "Mihomo" "mihomo" "tun*" "utun*" "clash*" "sing-box*")
LAN_V4=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255/32)
LAN_V6=(fe80::/10 fc00::/7 ff00::/8)

die()  { echo "airtight: $*" >&2; exit 1; }
info() { echo "airtight: $*"; }

need_root() { [[ $EUID -eq 0 ]] || die "需要 root 权限（sudo）"; }
need_nft()  { command -v nft >/dev/null || die "未找到 nft，请安装 nftables"; }

is_ipv4() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]]; }
is_ipv6() { [[ $1 == *:* ]]; }

# 从 mihomo 配置 / provider 文件中提取 server 字段（同时支持块状与行内写法）
extract_servers() {
  local f
  for f in "$@"; do
    [[ -r $f ]] || die "无法读取配置：$f"
    grep -oE '(^|[[:space:],{])server:[[:space:]]*["'\'']?[^"'\'',}[:space:]]+' "$f" \
      | sed -E 's/.*server:[[:space:]]*["'\'']?//' || true
  done
}

resolve_host() {
  local h=$1
  if is_ipv4 "$h" || is_ipv6 "$h"; then echo "$h"; return; fi
  getent ahosts "$h" 2>/dev/null | awk '{print $1}' | sort -u || true
}

collect_nodes() {
  local -a configs=() ; local nodes_file="" line
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config) configs+=("$2"); shift 2 ;;
      --nodes)  nodes_file=$2; shift 2 ;;
      *) shift ;;
    esac
  done
  {
    [[ ${#configs[@]} -gt 0 ]] && extract_servers "${configs[@]}"
    if [[ -n $nodes_file ]]; then
      [[ -r $nodes_file ]] || die "无法读取节点列表：$nodes_file"
      grep -vE '^[[:space:]]*(#|$)' "$nodes_file"
    fi
  } | sort -u | while read -r line; do resolve_host "$line"; done | sort -u
}

join_by() { local IFS=","; echo "$*"; }

render_ruleset() {
  local allow_lan=$1; shift
  local -a v4=() v6=() ; local a
  for a in "$@"; do if is_ipv6 "$a"; then v6+=("$a"); else v4+=("$a"); fi; done

  local e4="" e6=""
  [[ ${#v4[@]} -gt 0 ]] && e4=" elements = { $(join_by "${v4[@]}") };"
  [[ ${#v6[@]} -gt 0 ]] && e6=" elements = { $(join_by "${v6[@]}") };"
  echo "table inet $TABLE {"
  echo "  set nodes4 { type ipv4_addr; flags interval; auto-merge;$e4 }"
  echo "  set nodes6 { type ipv6_addr; flags interval; auto-merge;$e6 }"
  echo "  set boot4  { type ipv4_addr; elements = { $(join_by "${BOOTSTRAP_V4[@]}") }; }"
  if [[ $allow_lan == yes ]]; then
    echo "  set lan4 { type ipv4_addr; flags interval; elements = { $(join_by "${LAN_V4[@]}") }; }"
    echo "  set lan6 { type ipv6_addr; flags interval; elements = { $(join_by "${LAN_V6[@]}") }; }"
  fi
  echo "  chain output {"
  echo "    type filter hook output priority filter; policy drop;"
  echo "    oifname \"lo\" accept"
  local t; for t in "${TUN_NAMES[@]}"; do echo "    oifname \"$t\" accept"; done
  echo "    ct direction reply accept            # 入站连接的回包（保住 SSH 等远程会话）"
  if [[ $allow_lan == yes ]]; then
    echo "    ip daddr @lan4 accept"
    echo "    ip6 daddr @lan6 accept"
  fi
  echo "    udp sport 68 udp dport 67 accept      # DHCP"
  echo "    ip daddr @nodes4 accept"
  echo "    ip6 daddr @nodes6 accept"
  echo "    ip daddr @boot4 tcp dport { 53, 443 } accept"
  echo "    ip daddr @boot4 udp dport 53 accept"
  echo "    limit rate 10/minute log prefix \"airtight-drop: \" level info"
  echo "    counter drop"
  echo "  }"
  echo "}"
}

cmd_up() {
  need_root; need_nft
  local allow_lan=yes ; local -a pass=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config|--nodes) pass+=("$1" "$2"); shift 2 ;;
      --tun) TUN_NAMES+=("$2"); pass+=("$1" "$2"); shift 2 ;;
      --no-lan) allow_lan=no; pass+=("$1"); shift ;;
      *) die "未知参数：$1" ;;
    esac
  done
  [[ ${#pass[@]} -gt 0 ]] || die "至少提供 --config 或 --nodes"

  local -a addrs
  mapfile -t addrs < <(collect_nodes "${pass[@]}")
  [[ ${#addrs[@]} -gt 0 ]] || die "没有解析到任何节点地址，拒绝启用（否则代理也会被挡住）"

  mkdir -p "$STATE_DIR"
  printf '%q ' "${pass[@]}" > "$ARGS_FILE"
  printf '%s\n' "${addrs[@]}" > "$NODES_CACHE"

  apply_ruleset "$allow_lan" "${addrs[@]}"
  info "已启用：放行 ${#addrs[@]} 个节点地址，其余流量必须经过 TUN"
}

apply_ruleset() {
  local allow_lan=$1; shift
  local tmp; tmp=$(mktemp)
  render_ruleset "$allow_lan" "$@" > "$tmp"
  nft -c -f "$tmp" || { rm -f "$tmp"; die "规则校验失败"; }
  nft list table inet "$TABLE" >/dev/null 2>&1 && nft delete table inet "$TABLE"
  nft -f "$tmp"; rm -f "$tmp"
}

cmd_refresh() {
  [[ -r $ARGS_FILE ]] || die "没有历史参数，请先执行 up"
  local -a saved; eval "saved=($(cat "$ARGS_FILE"))"
  cmd_up "${saved[@]}"
}

# 开机时使用缓存的已解析地址（此时代理尚未启动，无需 DNS）
cmd_boot() {
  need_root; need_nft
  [[ -r $NODES_CACHE ]] || die "无节点缓存，请先执行 up"
  local allow_lan=yes
  [[ -r $ARGS_FILE ]] && grep -q -- '--no-lan' "$ARGS_FILE" && allow_lan=no
  local -a addrs; mapfile -t addrs < "$NODES_CACHE"
  apply_ruleset "$allow_lan" "${addrs[@]}"
  info "开机兜底已生效（${#addrs[@]} 个节点地址）"
}

cmd_down() {
  need_root; need_nft
  if nft list table inet "$TABLE" >/dev/null 2>&1; then
    nft delete table inet "$TABLE"; info "已关闭，网络恢复正常"
  else
    info "未启用"
  fi
}

cmd_status() {
  need_nft
  if nft list table inet "$TABLE" >/dev/null 2>&1; then
    info "状态：已启用"
    nft list chain inet "$TABLE" output | grep -E 'counter' || true
  else
    info "状态：未启用"
  fi
}

cmd_install() {
  need_root
  [[ -r $NODES_CACHE ]] || die "请先执行一次 up，生成节点缓存"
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
  info "已安装 systemd 服务：开机即阻断非 TUN 出站"
}

cmd_uninstall() {
  need_root
  systemctl disable --now airtight-killswitch.service 2>/dev/null || true
  rm -f "$UNIT" /usr/local/sbin/airtight
  systemctl daemon-reload
  info "已卸载服务（当前规则如仍在，请执行 down）"
}

case ${1:-} in
  up)        shift; cmd_up "$@" ;;
  refresh)   cmd_refresh ;;
  boot)      cmd_boot ;;
  down)      cmd_down ;;
  status)    cmd_status ;;
  install)   cmd_install ;;
  uninstall) cmd_uninstall ;;
  render)    shift; render_ruleset yes "$@" ;;   # 调试：仅打印规则
  *) sed -n '2,20p' "$0"; exit 1 ;;
esac
