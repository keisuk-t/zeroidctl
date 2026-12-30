#!/bin/sh
set -eu
cd "$(dirname "$0")"
zeroid=$(cd "${1:-../../zeroid}" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case "${2:-go}" in
  go)
    export ZEROIDCTL="$tmp/zeroidctl"
    go -C go build -o "$ZEROIDCTL" .
    ;;
  typescript)
    npm --prefix typescript run build
    export ZEROIDCTL="$PWD/typescript/dist/main.js"
    chmod +x "$ZEROIDCTL"
    ;;
  *)
    echo "usage: $0 [zeroid-directory] [go|typescript]" >&2
    exit 2
    ;;
esac
printf '{"Replace":{"%s/tests/integration/zeroidctl_test.go":"%s/testdata/rca_test.go"}}\n' "$zeroid" "$PWD" > "$tmp/overlay.json"
go -C "$zeroid" test -overlay "$tmp/overlay.json" -count=1 -v -run '^TestZeroidctlRCA$' ./tests/integration
