// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The X-Wing recovery public key, signed by the recovery signing key whose
/// public halves are in the device list's genesis entry (PROJECT.md §5.7,
/// design/POST_QUANTUM.md).
///
/// With it, any trusted device can lock a new epoch to the recovery secret
/// after a rotation, without knowing the secret, and a substituted key is
/// caught: only the secret's holder could have signed it. The signature is
/// hybrid (ECDSA and ML-DSA-65), so a substitution needs both broken.
public struct RecoveryKeyCertificate: Sendable, Hashable, Codable {
    public let accountID: UUID
    /// Raw X-Wing public key (1,216 bytes).
    public let envelopePublicKey: Data
    /// Hybrid signature by the recovery signing key (`HybridPublicKey`).
    public let signature: Data

    static let label = Data("milliMind recovery key v2".utf8)

    public init(accountID: UUID, envelopePublicKey: Data, signature: Data) {
        self.accountID = accountID
        self.envelopePublicKey = envelopePublicKey
        self.signature = signature
    }

    /// Made by the device holding the secret (when sync is turned on).
    public static func make(for secret: RecoverySecret, accountID: UUID) throws -> RecoveryKeyCertificate {
        let publicKey = secret.envelopePublicKey
        let signature = try secret.hybridSigningKey.signature(for: signedContent(accountID: accountID, publicKey: publicKey))
        return RecoveryKeyCertificate(accountID: accountID, envelopePublicKey: publicKey, signature: signature)
    }

    /// Whether the recovery signing key in the verified device list signed it.
    public func isValid(recoverySigningKey: HybridPublicKey, accountID: UUID) -> Bool {
        accountID == self.accountID
            && PostQuantumKEM.isWellFormedKey(envelopePublicKey)
            && recoverySigningKey.isValidSignature(signature, for: Self.signedContent(accountID: accountID, publicKey: envelopePublicKey))
    }

    static func signedContent(accountID: UUID, publicKey: Data) -> Data {
        var data = Data()
        data.appendLengthPrefixed(label)
        data.append(accountID.rawBytes)
        data.appendLengthPrefixed(publicKey)
        return data
    }
}
