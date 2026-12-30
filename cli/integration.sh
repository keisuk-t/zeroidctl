#!/bin/sh
set -eu
cd "$(dirname "$0")"
zeroid=$(cd "${1:-../../zeroid}" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ZEROIDCTL="$tmp/zeroidctl"
go -C go build -o "$ZEROIDCTL" .
printf '{"Replace":{"%s/tests/integration/zeroidctl_admin_test.go":"%s/testdata/cli_test.go"}}\n' "$zeroid" "$PWD" > "$tmp/overlay.json"
go -C "$zeroid" test -overlay "$tmp/overlay.json" -count=1 -v -run '^TestZeroidctlAdmin$' ./tests/integration
