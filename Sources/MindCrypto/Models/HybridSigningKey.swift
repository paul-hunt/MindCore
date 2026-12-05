// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// A P-256 ECDSA key and an ML-DSA-65 key that sign together
/// (SECURITY_DESIGN.md §2.1, §9.2): for the device list, the recovery certificate
/// and compaction records, where a forgery would let someone into the
/// account. See `HybridPublicKey` for the signature format.
public struct HybridSigningKey: Sendable {
    public let classical: DeviceSigningKey
    public let postQuantum: DevicePostQuantumSigningKey

    public init(classical: DeviceSigningKey, postQuantum: DevicePostQuantumSigningKey) {
        self.classical = classical
        self.postQuantum = postQuantum
    }

    public var publicKey: HybridPublicKey {
        HybridPublicKey(classical: classical.publicKey, postQuantum: postQuantum.publicKey)
    }

    /// The ECDSA signature (64 bytes) followed by the ML-DSA-65 one (3,309).
    public func signature(for message: Data) throws -> Data {
        try classical.signature(for: message) + postQuantum.signature(for: message)
    }
}
