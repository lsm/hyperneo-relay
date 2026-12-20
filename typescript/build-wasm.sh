#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p .build
(cd wasm && GOOS=js GOARCH=wasm go build -mod=readonly -trimpath -ldflags="-s -w" -o ../.build/noise.wasm .)
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" .build/
printf 'Noise Wasm bytes: %s\n' "$(wc -c < .build/noise.wasm | tr -d ' ')"
