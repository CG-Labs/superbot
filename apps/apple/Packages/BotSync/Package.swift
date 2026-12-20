// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

let package = Package(
    name: "BotSync",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotSync", targets: ["BotSync"]),
    ],
    dependencies: [
        .package(path: "../BotAPI"),
    ],
    targets: [
        .target(name: "BotSync", dependencies: ["BotAPI"], swiftSettings: strict),
        .testTarget(name: "BotSyncTests", dependencies: ["BotSync"], swiftSettings: strict),
    ]
)
