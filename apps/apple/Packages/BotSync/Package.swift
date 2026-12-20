// swift-tools-version: 6.0
import PackageDescription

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
        .target(name: "BotSync", dependencies: ["BotAPI"]),
        .testTarget(name: "BotSyncTests", dependencies: ["BotSync"]),
    ]
)
