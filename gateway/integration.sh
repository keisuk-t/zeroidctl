#!/bin/sh
set -eu
cd "$(dirname "$0")"
zeroid=$(cd "${1:-../../zeroid}" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GATEWAY="$tmp/gateway"
# The fixture signs for a fixed HTTPS issuer but listens on a random loopback port.
printf '{"Replace":{"%s/fixture.go":"%s/testdata/fixture.go"}}\n' "$PWD" "$PWD" > "$tmp/client.json"
go build -overlay "$tmp/client.json" -o "$GATEWAY" .
printf '{"Replace":{"%s/tests/integration/gateway_test.go":"%s/testdata/gateway_test.go"}}\n' "$zeroid" "$PWD" > "$tmp/server.json"
go -C "$zeroid" test -overlay "$tmp/server.json" -count=1 -v -run '^TestZeroidctlGateway$' ./tests/integration
