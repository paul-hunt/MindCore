// swift-tools-version: 6.2
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

// MindCore: milliMind's open-source security modules.
//
// Boundary rules (enforced by Scripts/check-boundary.sh):
// - No third-party package dependencies.
// - These modules never import milliMind's closed-source modules.
// - Only MindAPI may perform networking.

import PackageDescription

let package = Package(
    name: "MindCore",
    platforms: [
        // CryptoKit's X-Wing and ML-DSA need iOS and macOS 26 (SECURITY_DESIGN.md §9).
        .iOS(.v26),
        .macOS(.v26),
    ],
    products: [
        .library(name: "MindCrypto", targets: ["MindCrypto"]),
        .library(name: "MindSecurity", targets: ["MindSecurity"]),
        .library(name: "MindSync", targets: ["MindSync"]),
        .library(name: "MindAPI", targets: ["MindAPI"]),
    ],
    targets: [
        .target(name: "MindCrypto"),
        .target(name: "MindSecurity", dependencies: ["MindCrypto"]),
        .target(name: "MindSync", dependencies: ["MindCrypto"]),
        .target(name: "MindAPI", dependencies: ["MindCrypto", "MindSync"]),
        .testTarget(name: "MindCryptoTests", dependencies: ["MindCrypto"]),
        .testTarget(name: "MindSecurityTests", dependencies: ["MindSecurity", "MindCrypto"]),
        .testTarget(name: "MindSyncTests", dependencies: ["MindSync"]),
        .testTarget(name: "MindAPITests", dependencies: ["MindAPI"], resources: [.copy("Fixtures")]),
    ],
    swiftLanguageModes: [.v6]
)
