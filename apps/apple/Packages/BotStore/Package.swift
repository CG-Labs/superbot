// swift-tools-version: 6.0
import PackageDescription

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
        .target(name: "BotStore", dependencies: ["BotAPI"]),
        .testTarget(name: "BotStoreTests", dependencies: ["BotStore"]),
    ]
)
