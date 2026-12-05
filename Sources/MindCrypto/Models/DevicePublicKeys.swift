// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// A device's ID and public keys: everything about a device that may appear
/// in the clear (PROJECT.md §5.4, design/POST_QUANTUM.md).
public struct DevicePublicKeys: Sendable, Hashable, Codable {
    public let deviceID: UUID
    /// Compressed P-256 ECDSA public key (33 bytes): record envelopes, and
    /// the classical half of hybrid signatures.
    public let signingKey: Data
    /// Compressed P-256 key-agreement public key (33 bytes): the pairing
    /// channel only, where the QR code's secret is also needed.
    public let keyAgreementKey: Data
    /// Raw ML-DSA-65 public key (1,952 bytes): the post-quantum half of
    /// hybrid signatures.
    public let postQuantumSigningKey: Data
    /// Raw X-Wing public key (1,216 bytes): key envelopes are sealed to it.
    public let envelopeKey: Data

    public init(deviceID: UUID, signingKey: Data, keyAgreementKey: Data, postQuantumSigningKey: Data, envelopeKey: Data) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
        self.postQuantumSigningKey = postQuantumSigningKey
        self.envelopeKey = envelopeKey
    }

    /// The key that signs this device's device-list entries and compaction records.
    public var hybridSigningKey: HybridPublicKey {
        HybridPublicKey(classical: signingKey, postQuantum: postQuantumSigningKey)
    }

    /// Whether every key decodes.
    public var isWellFormed: Bool {
        Self.isWellFormedKey(signingKey) && Self.isWellFormedKey(keyAgreementKey)
            && HybridPublicKey.isWellFormedPostQuantumKey(postQuantumSigningKey)
            && PostQuantumKEM.isWellFormedKey(envelopeKey)
    }

    /// Whether `key` is a compressed P-256 public key.
    public static func isWellFormedKey(_ key: Data) -> Bool {
        (try? P256.Signing.PublicKey(compressedRepresentation: key)) != nil
    }
}
