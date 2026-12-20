// swift-tools-version:6.0
// Swift bindings for SuperBot protocol v1, generated at build time from ../../openapi.yaml
// by Swift OpenAPI Generator. Versions are pinned exactly; Package.resolved pins the rest.
import PackageDescription

let package = Package(
    name: "SuperBotProtocol",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "SuperBotProtocol", targets: ["SuperBotProtocol"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-openapi-generator", exact: "1.14.4"),
        .package(url: "https://github.com/apple/swift-openapi-runtime", exact: "1.13.4"),
    ],
    targets: [
        .target(
            name: "SuperBotProtocol",
            dependencies: [
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
            ],
            plugins: [
                .plugin(name: "OpenAPIGenerator", package: "swift-openapi-generator"),
            ]
        ),
        .testTarget(
            name: "SuperBotProtocolTests",
            dependencies: ["SuperBotProtocol"]
        ),
    ]
)
