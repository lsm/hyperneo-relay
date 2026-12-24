// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "SwiftEnd",
    platforms: [.macOS(.v26)],
    // Named, because a checkout's directory can have any name.
    dependencies: [.package(name: "hyperneo-relay", path: "../../../../..")],
    targets: [.executableTarget(name: "SwiftEnd", dependencies: [.product(name: "RelaySDK", package: "hyperneo-relay")])]
)
