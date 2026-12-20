// swift-tools-version: 6.2
import Foundation
import PackageDescription

// Release builds download the prebuilt Noise XCFramework attached to the tagged GitHub release.
// Set RELAY_NOISE_LOCAL=1 after running `sh swift/build-noise.sh` to build against the local copy
// and to include the test target.
let local = ProcessInfo.processInfo.environment["RELAY_NOISE_LOCAL"] == "1"
// Apps down to iOS 17 and macOS 14 link the SDK. Before iOS 26 and macOS 26 it cannot verify ML-DSA-65 and
// refuses every core object, so the relay works only there. The tests use those systems' APIs, so test runs
// also set RELAY_SDK_TESTS=1 to build everything for them.
let testing = ProcessInfo.processInfo.environment["RELAY_SDK_TESTS"] == "1"

let noise: Target = local
    ? .binaryTarget(name: "RelayNoise", path: "swift/.build-noise/RelayNoise.xcframework")
    : .binaryTarget(
        name: "RelayNoise",
        url: "https://github.com/lsm/hyperneo-relay/releases/download/v0.1.0/RelayNoise.xcframework.zip",
        checksum: "76259847b22d8fc283c478c1b0d7ac4145fce0a9f811ef8120648f325335f2e7")

var targets: [Target] = [
    noise,
    .target(name: "RelaySDK", dependencies: ["RelayNoise"], path: "swift/Sources/RelaySDK"),
]
if local && testing {
    targets.append(.testTarget(name: "RelaySDKTests", dependencies: ["RelaySDK"],
                               path: "swift/Tests/RelaySDKTests", resources: [.copy("Fixtures")]))
}

let package = Package(
    name: "hyperneo-relay",
    platforms: testing ? [.iOS(.v26), .macOS(.v26)] : [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "RelaySDK", targets: ["RelaySDK"])],
    targets: targets
)
