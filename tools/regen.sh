#!/usr/bin/env bash
# Regenerate every preset: English into config/, Chinese into config/zh-CN/.
# Run after changing profiles/ or tools/airtight_gen.py; CI fails if config/ is out of date.
set -euo pipefail
cd "$(dirname "$0")/.."
gen() {  # profile-dir output-dir
  mkdir -p "$2/topologies" "$2/scripts" "$2/shadowrocket"
  for p in "$1"/*.toml; do
    n=$(basename "$p" .toml)
    python3 tools/airtight_gen.py "$p" -o "$2/topologies/$n.yaml" 2>/dev/null
    python3 tools/airtight_gen.py "$p" -t mihomo-js -o "$2/scripts/$n.js" 2>/dev/null
    python3 tools/airtight_gen.py "$p" -t shadowrocket -o "$2/shadowrocket/$n.conf" 2>/dev/null
  done
  cp "$2/topologies/direct.yaml" "$2/mihomo-airtight.yaml"
}
gen profiles config
gen profiles/zh-CN config/zh-CN
echo "regenerated config/ and config/zh-CN/"
