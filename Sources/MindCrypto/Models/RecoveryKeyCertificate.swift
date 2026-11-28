// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The recovery public key, signed by the recovery signing key whose public
/// half is in the device list's genesis entry (PROJECT.md §5.7).
///
/// With it, any trusted device can lock a new epoch to the recovery secret
/// after a rotation, without knowing the secret, and a substituted key is
/// caught: only the secret's holder could have signed it.
public struct RecoveryKeyCertificate: Sendable, Hashable, Codable {
    public let accountID: UUID
    /// Compressed P-256 key-agreement public key.
    public let keyAgreementPublicKey: Data
    /// Raw 64-byte ECDSA signature by the recovery signing key.
    public let signature: Data

    static let label = Data("milliMind recovery key v1".utf8)

    public init(accountID: UUID, keyAgreementPublicKey: Data, signature: Data) {
        self.accountID = accountID
        self.keyAgreementPublicKey = keyAgreementPublicKey
        self.signature = signature
    }

    /// Made by the device holding the secret (when sync is turned on).
    public static func make(for secret: RecoverySecret, accountID: UUID) throws -> RecoveryKeyCertificate {
        let publicKey = secret.keyAgreementPublicKey
        let signature = try secret.signingKey.signature(for: signedContent(accountID: accountID, publicKey: publicKey))
        return RecoveryKeyCertificate(accountID: accountID, keyAgreementPublicKey: publicKey, signature: signature)
    }

    /// Whether the recovery signing key in the verified device list signed it.
    public func isValid(recoverySigningPublicKey: Data, accountID: UUID) -> Bool {
        accountID == self.accountID
            && (try? P256.KeyAgreement.PublicKey(compressedRepresentation: keyAgreementPublicKey)) != nil
            && SignatureVerifier.isValid(signature, for: Self.signedContent(accountID: accountID, publicKey: keyAgreementPublicKey), publicKey: recoverySigningPublicKey)
    }

    static func signedContent(accountID: UUID, publicKey: Data) -> Data {
        var data = Data()
        data.appendLengthPrefixed(label)
        data.append(accountID.rawBytes)
        data.appendLengthPrefixed(publicKey)
        return data
    }
}
