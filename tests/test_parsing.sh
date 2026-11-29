#!/usr/bin/env bash
# kill switch 节点解析回归测试：第一跳放行、落地排除、重叠按落地处理
set -euo pipefail
cd "$(dirname "$0")/.."
expected=$'198.51.100.21\n198.51.100.22'
for os in linux macos; do
  got=$(bash "killswitch/$os/airtight.sh" nodes \
        --config tests/fixtures/subscription.yaml --config config/topologies/double-chain.yaml 2>/dev/null)
  if [[ $got != "$expected" ]]; then
    echo "FAIL [$os]: got <$got>"; exit 1
  fi
  echo "PASS [$os]"
done

# Messages: English by default, Chinese with AIRTIGHT_LANG=zh or a zh_* locale
for os in linux macos; do
  en=$(LANG=C.UTF-8 bash "killswitch/$os/airtight.sh" 2>&1 || true)
  zh=$(AIRTIGHT_LANG=zh bash "killswitch/$os/airtight.sh" 2>&1 || true)
  zl=$(LANG=zh_CN.UTF-8 bash "killswitch/$os/airtight.sh" 2>&1 || true)
  err=$(LANG=C.UTF-8 bash "killswitch/$os/airtight.sh" render --config 2>&1 || true)
  if [[ $en != *"Usage:"* || $zh != *"用法："* || $zl != *"用法："* || $err != *"--config needs a value"* ]]; then
    echo "FAIL [$os]: language selection"; exit 1
  fi
  echo "PASS [$os] messages"
done
