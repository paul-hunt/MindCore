// swift-tools-version: 6.0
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
        // Provisional; see PROJECT.md §14 (minimum OS versions TBD).
        .iOS(.v18),
        .macOS(.v15),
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
        .testTarget(name: "MindSecurityTests", dependencies: ["MindSecurity"]),
        .testTarget(name: "MindSyncTests", dependencies: ["MindSync"]),
        .testTarget(name: "MindAPITests", dependencies: ["MindAPI"]),
    ],
    swiftLanguageModes: [.v6]
)
