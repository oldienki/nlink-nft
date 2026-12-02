#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "==> Running unit tests..."
cargo test --lib

echo "==> Building integration test binary..."
TEST_BIN="$(
  cargo test --test netns_e2e --no-run --message-format=json \
    | python3 -c '
import sys, json
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "netns_e2e":
        print(msg["executable"])
        break
'
)"

if [[ -z "${TEST_BIN:-}" || ! -x "$TEST_BIN" ]]; then
  echo "ERROR: failed to locate netns_e2e test binary" >&2
  exit 1
fi

TESTS=()
while IFS= read -r line; do
  if [[ "$line" =~ ^([a-zA-Z0-9_:]+):\ test$ ]]; then
    TESTS+=("${BASH_REMATCH[1]}")
  fi
done < <("$TEST_BIN" --ignored --list)

if [[ ${#TESTS[@]} -eq 0 ]]; then
  echo "No ignored netns tests found."
  exit 0
fi

echo "==> Running ${#TESTS[@]} netns tests in isolated unshare -Urn..."
for test_name in "${TESTS[@]}"; do
  echo "  -> $test_name"
  unshare -Urn bash -euo pipefail -c '
    ip link set lo up
    exec "$1" --ignored --exact "$2" --nocapture
  ' _ "$TEST_BIN" "$test_name"
done

echo "==> All tests passed!"
