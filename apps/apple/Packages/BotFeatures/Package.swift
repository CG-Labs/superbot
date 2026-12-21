// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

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
            ],
            swiftSettings: strict
        ),
        .testTarget(
            name: "BotFeaturesTests",
            dependencies: [
                "BotFeatures",
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "BotAuth", package: "BotAuth"),
                .product(name: "BotStore", package: "BotStore"),
                .product(name: "BotSync", package: "BotSync"),
            ],
            swiftSettings: strict
        ),
    ]
)
