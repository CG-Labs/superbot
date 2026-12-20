// swift-tools-version: 6.2
import PackageDescription

// Warnings fail the build here, not in generated or third-party code.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

let package = Package(
    name: "BotDesign",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BotDesign", targets: ["BotDesign"]),
    ],
    targets: [
        .target(name: "BotDesign", swiftSettings: strict),
        .testTarget(name: "BotDesignTests", dependencies: ["BotDesign"], swiftSettings: strict),
    ]
)
