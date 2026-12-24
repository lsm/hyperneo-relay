#!/bin/sh
# Builds both ends into the directory VERIFY_OUT, outside the checkout. Pass "ts" or "swift" to build only one.
# SDK_ROOT builds another copy of this repository, such as an older release.
set -eu
: "${VERIFY_OUT:?set VERIFY_OUT to a build directory outside the checkout}"
scripts=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${SDK_ROOT:-$scripts/../../../..}" && pwd)
mkdir -p "$VERIFY_OUT"
out=$(cd "$VERIFY_OUT" && pwd)
case "$out/" in "$root"/*) echo "VERIFY_OUT must be outside the checkout" >&2; exit 2 ;; esac
only=${1:-}
mkdir -p "$out/run"
cp "$scripts"/*.ts "$out/run/"

if [ "$only" != swift ]; then
  # The end imports the packed tarball, so this checks the files a user installs.
  rm -rf "$out/typescript" "$out/run/node_modules" "$out/run"/package*.json "$out/run"/*.tgz
  mkdir -p "$out/typescript"
  (cd "$root/typescript" && tar -cf - --exclude node_modules --exclude dist --exclude .build .) | tar -xf - -C "$out/typescript"
  (cd "$out/typescript" && npm ci --include=dev --no-audit --no-fund && npm run build:wasm && npm run build && npm pack --pack-destination "$out/run")
  (cd "$out/run" && printf '{"private":true,"type":"module"}\n' > package.json && npm install --no-audit --no-fund ./hyperneo-relay-*.tgz)
  # The same end as one executable, the way some apps ship it.
  if command -v bun >/dev/null; then
    (cd "$out/run" && bun build --compile end.ts --outfile end-compiled)
  fi
fi
if [ "$only" != ts ]; then
  # Without RELAY_NOISE_LOCAL the package downloads the released Noise library, as an app does.
  rm -rf "$out/swift-end"
  mkdir -p "$out/swift-end"
  cp -R "$scripts/swift-end/Sources" "$out/swift-end/"
  sed "s|\"../../../../..\"|\"$root\"|" "$scripts/swift-end/Package.swift" > "$out/swift-end/Package.swift"
  env -u RELAY_NOISE_LOCAL -u RELAY_SDK_TESTS swift build -c release --package-path "$out/swift-end" --scratch-path "$out/swift-build"
fi
