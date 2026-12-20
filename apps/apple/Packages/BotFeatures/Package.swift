// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BotFeatures",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotFeatures", targets: ["BotFeatures"]),
    ],
    dependencies: [
        .package(path: "../BotAPI"),
        .package(path: "../BotAuth"),
        .package(path: "../BotDesign"),
        .package(path: "../BotStore"),
        .package(path: "../BotSync"),
    ],
    targets: [
        .target(
            name: "BotFeatures",
            dependencies: [
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "BotAuth", package: "BotAuth"),
                .product(name: "BotDesign", package: "BotDesign"),
                .product(name: "BotStore", package: "BotStore"),
                .product(name: "BotSync", package: "BotSync"),
            ]
        ),
        .testTarget(name: "BotFeaturesTests", dependencies: ["BotFeatures"]),
    ]
)
