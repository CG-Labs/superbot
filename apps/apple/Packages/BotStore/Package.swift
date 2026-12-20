// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

let package = Package(
    name: "BotStore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotStore", targets: ["BotStore"]),
    ],
    dependencies: [
        .package(path: "../BotAPI"),
    ],
    targets: [
        .target(name: "BotStore", dependencies: ["BotAPI"], swiftSettings: strict),
        .testTarget(name: "BotStoreTests", dependencies: ["BotStore"], swiftSettings: strict),
    ]
)
