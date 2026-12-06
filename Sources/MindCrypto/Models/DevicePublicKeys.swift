// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// A device's ID and public keys: everything about a device that may appear
/// in the clear (SECURITY_DESIGN.md §2.1, §4).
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
    /// The membership key's compressed P-256 half (33 bytes): with the
    /// next, signs this device's device-list entries that change who's in
    /// the journal. Using it needs the device owner (SECURITY_DESIGN.md §4.3).
    public let membershipSigningKey: Data
    /// The membership key's raw ML-DSA-65 half (1,952 bytes).
    public let membershipPostQuantumSigningKey: Data

    public init(deviceID: UUID, signingKey: Data, keyAgreementKey: Data, postQuantumSigningKey: Data, envelopeKey: Data,
                membershipSigningKey: Data, membershipPostQuantumSigningKey: Data) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
        self.postQuantumSigningKey = postQuantumSigningKey
        self.envelopeKey = envelopeKey
        self.membershipSigningKey = membershipSigningKey
        self.membershipPostQuantumSigningKey = membershipPostQuantumSigningKey
    }

    /// The key that signs this device's compaction records, checkpoints,
    /// and the device-list entries that don't change membership.
    public var hybridSigningKey: HybridPublicKey {
        HybridPublicKey(classical: signingKey, postQuantum: postQuantumSigningKey)
    }

    /// The key that signs this device's `addDevice`, `revokeDevice` and
    /// `rotateRecovery` entries.
    public var membershipKey: HybridPublicKey {
        HybridPublicKey(classical: membershipSigningKey, postQuantum: membershipPostQuantumSigningKey)
    }

    /// Whether every key decodes, and the membership key is its own: not
    /// the key background sync signs with.
    public var isWellFormed: Bool {
        Self.isWellFormedKey(signingKey) && Self.isWellFormedKey(keyAgreementKey)
            && HybridPublicKey.isWellFormedPostQuantumKey(postQuantumSigningKey)
            && PostQuantumKEM.isWellFormedKey(envelopeKey)
            && membershipKey.isWellFormed
            && membershipSigningKey != signingKey && membershipPostQuantumSigningKey != postQuantumSigningKey
    }

    /// Whether `key` is a compressed P-256 public key.
    public static func isWellFormedKey(_ key: Data) -> Bool {
        (try? P256.Signing.PublicKey(compressedRepresentation: key)) != nil
    }
}
