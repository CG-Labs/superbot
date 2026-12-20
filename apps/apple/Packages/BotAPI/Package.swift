// swift-tools-version: 6.2
import PackageDescription

// BotAPI speaks protocol v1 through the generated SuperBotProtocol package (ADR 0360, ADR 0364).
// Its generator needs a Swift 6.2 toolchain (Xcode 26); the language mode stays Swift 6.

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

let package = Package(
    name: "BotAPI",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotAPI", targets: ["BotAPI"]),
    ],
    dependencies: [
        .package(name: "SuperBotProtocol", path: "../../../../protocol/v1/codegen/swift"),
        .package(url: "https://github.com/apple/swift-openapi-runtime", exact: "1.13.4"),
        .package(url: "https://github.com/apple/swift-openapi-urlsession", exact: "1.4.0"),
        .package(url: "https://github.com/apple/swift-http-types", exact: "1.9.0"),
    ],
    targets: [
        .target(
            name: "BotAPI",
            dependencies: [
                .product(name: "SuperBotProtocol", package: "SuperBotProtocol"),
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "OpenAPIURLSession", package: "swift-openapi-urlsession"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ],
            swiftSettings: strict
        ),
        .testTarget(
            name: "BotAPITests",
            dependencies: [
                "BotAPI",
                .product(name: "SuperBotProtocol", package: "SuperBotProtocol"),
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ],
            swiftSettings: strict
        ),
    ]
)
