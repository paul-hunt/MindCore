// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// One device's identity (PROJECT.md §5.2, design/POST_QUANTUM.md): its ID
/// and four keys. Created when the user turns on sync, or when a new device
/// starts pairing, and never leaves the device.
public struct DeviceIdentity: Sendable {
    public let deviceID: UUID
    /// P-256 ECDSA: record envelopes, and the classical half of hybrid signatures.
    public let signingKey: DeviceSigningKey
    /// P-256: the pairing channel.
    public let keyAgreementKey: DeviceKeyAgreementKey
    /// ML-DSA-65: the post-quantum half of hybrid signatures.
    public let postQuantumSigningKey: DevicePostQuantumSigningKey
    /// X-Wing: receives key envelopes.
    public let envelopeKey: DeviceEnvelopeKey

    public init(deviceID: UUID, signingKey: DeviceSigningKey, keyAgreementKey: DeviceKeyAgreementKey,
                postQuantumSigningKey: DevicePostQuantumSigningKey, envelopeKey: DeviceEnvelopeKey) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
        self.postQuantumSigningKey = postQuantumSigningKey
        self.envelopeKey = envelopeKey
    }

    /// Generates every key, in the Secure Enclave where it can be.
    public static func generate(deviceID: UUID, preferSecureEnclave: Bool = true) throws -> DeviceIdentity {
        DeviceIdentity(
            deviceID: deviceID,
            signingKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            keyAgreementKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            postQuantumSigningKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            envelopeKey: try .generate()
        )
    }

    /// Signs device-list entries, compaction records and checkpoints.
    public var hybridSigningKey: HybridSigningKey {
        HybridSigningKey(classical: signingKey, postQuantum: postQuantumSigningKey)
    }

    public var publicKeys: DevicePublicKeys {
        DevicePublicKeys(deviceID: deviceID, signingKey: signingKey.publicKey, keyAgreementKey: keyAgreementKey.publicKey,
                         postQuantumSigningKey: postQuantumSigningKey.publicKey, envelopeKey: envelopeKey.publicKey)
    }
}
