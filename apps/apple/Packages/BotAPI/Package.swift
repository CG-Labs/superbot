// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BotAPI",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotAPI", targets: ["BotAPI"]),
    ],
    targets: [
        .target(name: "BotAPI"),
        .testTarget(name: "BotAPITests", dependencies: ["BotAPI"]),
    ]
)
