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

# bash 3.2 (macOS) reads a byte of 。or：right after $NAME as part of the name, so "$X：" is an
# unbound variable under set -u. Every variable directly before a non-ASCII character needs braces.
for os in linux macos; do
  bad=$(LC_ALL=C grep -nE '\$[A-Za-z_][A-Za-z0-9_]*[^ -~[:space:]]' "killswitch/$os/airtight.sh" || true)
  [[ -z $bad ]] || { echo "FAIL [$os]: write \${NAME} before a non-ASCII character:"; echo "$bad"; exit 1; }
  echo "PASS [$os] braces before non-ASCII"
done
