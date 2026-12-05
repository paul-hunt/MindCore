// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import MindCrypto

extension HybridSigningKey {
    /// A software key pair, as a recovery signing key stands in for in tests.
    static func generateForTests() throws -> HybridSigningKey {
        HybridSigningKey(classical: try .generate(preferSecureEnclave: false), postQuantum: try .generate(preferSecureEnclave: false))
    }
}
