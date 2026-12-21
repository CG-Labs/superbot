// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

// swift-crypto is CryptoKit on Apple platforms and BoringSSL on Linux; BotAuth uses only its
// SHA-256, for PKCE (ADR 0371). The runtime and HTTP types let the tests run a fake botd over
// the same transport protocol as BotAPI.
let package = Package(
    name: "BotAuth",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotAuth", targets: ["BotAuth"]),
    ],
    dependencies: [
        .package(path: "../BotAPI"),
        .package(url: "https://github.com/apple/swift-crypto", exact: "5.4.0"),
        .package(url: "https://github.com/apple/swift-openapi-runtime", exact: "1.13.4"),
        .package(url: "https://github.com/apple/swift-http-types", exact: "1.9.0"),
    ],
    targets: [
        .target(
            name: "BotAuth",
            dependencies: [
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: strict
        ),
        .testTarget(
            name: "BotAuthTests",
            dependencies: [
                "BotAuth",
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ],
            swiftSettings: strict
        ),
    ]
)
