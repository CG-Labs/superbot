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
        .package(path: "../BotStore"),
        // Tests only: a scripted transport plays botd. Pinned exactly as BotAPI pins them.
        .package(url: "https://github.com/apple/swift-openapi-runtime", exact: "1.13.4"),
        .package(url: "https://github.com/apple/swift-http-types", exact: "1.9.0"),
    ],
    targets: [
        .target(
            name: "BotSync",
            dependencies: [
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "BotStore", package: "BotStore"),
            ],
            swiftSettings: strict
        ),
        .testTarget(
            name: "BotSyncTests",
            dependencies: [
                "BotSync",
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "BotStore", package: "BotStore"),
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ],
            swiftSettings: strict
        ),
    ]
)
