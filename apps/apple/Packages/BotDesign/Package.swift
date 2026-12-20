// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BotDesign",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotDesign", targets: ["BotDesign"]),
    ],
    targets: [
        .target(name: "BotDesign"),
        .testTarget(name: "BotDesignTests", dependencies: ["BotDesign"]),
    ]
)
