// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BotAuth",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotAuth", targets: ["BotAuth"]),
    ],
    dependencies: [
        .package(path: "../BotAPI"),
    ],
    targets: [
        .target(name: "BotAuth", dependencies: ["BotAPI"]),
        .testTarget(name: "BotAuthTests", dependencies: ["BotAuth"]),
    ]
)
