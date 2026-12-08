#!/usr/bin/env bash
# Tests scripts/check-macos-runners.sh: the repository's workflows pass, and
# each case below, one workflow per case, passes or fails as expected.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
script="$here/scripts/check-macos-runners.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$script" "$here/.github/workflows" > /dev/null
echo "ok: pass: the repository's workflows"

check() { # <expected: pass|fail> <description> <jobs block>
  rm -f "$work"/*.yml
  printf 'name: t\non: pull_request\njobs:\n%s\n' "$3" > "$work/w.yml"
  local result=pass
  "$script" "$work" > "$work/out" 2>&1 || result=fail
  if [[ "$result" != "$1" ]]; then
    echo "FAIL: expected $1, got ${result}: $2"
    sed 's/^/    /' "$work/out"
    exit 1
  fi
  echo "ok: $1: $2"
}

linux='  a:
    runs-on: ubuntu-latest
    steps:
      - run: true'
mac='  m:
    runs-on: macos-15
    steps:
      - run: true'
upload='      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: mcp-apple-darwin'
node='      - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0'

check pass "one macOS job" "$linux
$mac"
check fail "two macOS jobs" "$mac
  m2:
    runs-on: macos-14
    steps:
      - run: true"
check fail "one macOS job and a matrix with a macOS entry" "$mac
  b:
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
          - os: macos-15
    runs-on: \${{ matrix.os }}
    steps:
      - run: true"
check fail "a matrix with two macOS entries" "  b:
    strategy:
      matrix:
        include:
          - os: macos-15
            target: aarch64-apple-darwin
          - os: macos-15
            target: x86_64-apple-darwin
    runs-on: \${{ matrix.os }}
    steps:
      - run: true"
check pass "a matrix with one macOS entry and no other macOS job" "  b:
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
          - os: macos-15
    runs-on: \${{ matrix.os }}
    steps:
      - run: true"
check fail "a runs-on expression that cannot be counted" "  b:
    runs-on: \${{ vars.RUNNER }}
    steps:
      - run: true"
check fail "macOS in another case" "$mac
  m2:
    runs-on: macOS-latest
    steps:
      - run: true"
check pass "release upload before Node" "  m:
    runs-on: macos-15
    steps:
$upload
$node
      - run: npm ci --prefix x"
check fail "setup-node before the release upload" "  m:
    runs-on: macos-15
    steps:
$node
$upload"
check fail "npm ci before the release upload" "  m:
    runs-on: macos-15
    steps:
      - run: npm ci --prefix x
$upload"
check pass "Node before an upload that is not a release archive" "  a:
    runs-on: ubuntu-latest
    steps:
$node
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: cyclonedx-sbom"

# Two macOS jobs split across two files are counted per file.
rm -f "$work"/*.yml
printf 'name: t\non: pull_request\njobs:\n%s\n' "$mac" > "$work/w.yml"
printf 'name: u\non: pull_request\njobs:\n%s\n' "$mac" > "$work/other.yml"
"$script" "$work" > /dev/null
echo "ok: pass: one macOS job in each of two workflows"

rm -f "$work"/*.yml
if "$script" "$work" > /dev/null 2>&1; then
  echo "FAIL: an empty directory passed"
  exit 1
fi
echo "ok: fail: no workflows"
