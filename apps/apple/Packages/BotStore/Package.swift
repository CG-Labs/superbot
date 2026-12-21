// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

// swift-crypto is CryptoKit on Apple platforms and BoringSSL on Linux; BotStore uses only its
// SHA-256, to name each partition's file without putting an origin or Account ID on disk.
let package = Package(
    name: "BotStore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotStore", targets: ["BotStore"]),
    ],
    dependencies: [
        .package(path: "../BotAPI"),
        .package(url: "https://github.com/apple/swift-crypto", exact: "5.4.0"),
    ],
    targets: [
        .target(
            name: "BotStore",
            dependencies: [
                .product(name: "BotAPI", package: "BotAPI"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: strict
        ),
        .testTarget(name: "BotStoreTests", dependencies: ["BotStore"], swiftSettings: strict),
    ]
)
