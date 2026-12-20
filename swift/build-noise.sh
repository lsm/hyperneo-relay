#!/bin/sh
set -eu
cd "$(dirname "$0")"
output=$(pwd)/.build-noise
mkdir -p "$output"
host=$(rustc -vV | sed -n 's/^host: //p')
# Keep build-machine paths out of the published static libraries.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(pwd)=/src"

build() {
  cargo build --locked --release --manifest-path noise/Cargo.toml --target-dir "$output/cargo" --target "$1"
}

build "$host"
set -- -library "$output/cargo/$host/release/librelay_noise.a" -headers "$PWD/noise/include"

if [ "${RELAY_NOISE_MAC_ONLY:-0}" != 1 ]; then
  IPHONEOS_DEPLOYMENT_TARGET=17.0 build aarch64-apple-ios
  IPHONEOS_DEPLOYMENT_TARGET=17.0 build aarch64-apple-ios-sim
  set -- "$@" -library "$output/cargo/aarch64-apple-ios/release/librelay_noise.a" -headers "$PWD/noise/include" \
    -library "$output/cargo/aarch64-apple-ios-sim/release/librelay_noise.a" -headers "$PWD/noise/include"
fi

# The generated XCFramework is recreated only after all three libraries build.
rm -rf "$output/RelayNoise.xcframework"
xcodebuild -create-xcframework "$@" -output "$output/RelayNoise.xcframework"
mkdir -p Tests/RelaySDKTests/Fixtures
cp ../vectors/e2e-relay-vectors.json Tests/RelaySDKTests/Fixtures/
cp ../vectors/e2e-relay-v1-session-vectors.json Tests/RelaySDKTests/Fixtures/
cp ../vectors/e2e-relay-v1-vectors.json Tests/RelaySDKTests/Fixtures/
