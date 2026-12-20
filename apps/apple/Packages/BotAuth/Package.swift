// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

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
        .target(name: "BotAuth", dependencies: ["BotAPI"], swiftSettings: strict),
        .testTarget(name: "BotAuthTests", dependencies: ["BotAuth"], swiftSettings: strict),
    ]
)
