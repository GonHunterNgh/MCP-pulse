// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "MCPPulse",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(
            name: "MCPPulse",
            targets: ["MCPPulse"]
        )
    ],
    targets: [
        .executableTarget(
            name: "MCPPulse",
            path: "Sources/MCPPulse",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        ),
        .testTarget(
            name: "MCPPulseTests",
            dependencies: ["MCPPulse"],
            path: "Tests/MCPPulseTests",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
