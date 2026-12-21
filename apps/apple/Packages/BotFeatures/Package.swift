// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

// swift-crypto is CryptoKit on Apple platforms and BoringSSL on Linux; BotFeatures uses only its
// SHA-256, to check each card's digest against exactly what it shows.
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
        .package(url: "https://github.com/apple/swift-crypto", exact: "5.4.0"),
        // Tests only: a fake botd plays the Server. Pinned exactly as BotAPI pins them.
        .package(url: "https://github.com/apple/swift-openapi-runtime", exact: "1.13.4"),
        .package(url: "https://github.com/apple/swift-http-types", exact: "1.9.0"),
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
                .product(name: "Crypto", package: "swift-crypto"),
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
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ],
            swiftSettings: strict
        ),
    ]
)
