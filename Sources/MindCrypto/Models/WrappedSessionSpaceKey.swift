// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// A copy of this device's Session space key that only the 24-word
/// recovery secret opens (PROJECT.md §9.4, §10), so encrypted backups can
/// carry sessions.
///
/// It's made while Session space is open, the only time the key is read,
/// and kept beside the sealed sessions. A backup made later, with Session
/// space locked, takes both as they are: the sessions stay sealed, and the
/// key stays sealed to the recovery public key with HPKE (DHKEM(P-256,
/// HKDF-SHA256), HKDF-SHA256, AES-256-GCM), as backups themselves are.
///
/// Restoring opens it with the words, opens each session, and seals them
/// again under the new device's own key. This copy is never stored as the
/// new device's key.
public struct WrappedSessionSpaceKey: Sendable, Hashable, Codable {
    /// The recovery public key (compressed P-256) it's sealed to.
    public let recoveryPublicKey: Data
    public let encapsulatedKey: Data
    public let sealedKey: Data

    static let hpkeInfo = Data("milliMind.v1.session-space-backup".utf8)

    /// Seals `key` to `recoveryPublicKey`.
    public init(_ key: SessionSpaceKey, recoveryPublicKey: Data) throws {
        guard let recipient = try? P256.KeyAgreement.PublicKey(compressedRepresentation: recoveryPublicKey) else {
            throw MindCryptoError.invalidPublicKey
        }
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: JournalBackup.ciphersuite, info: Self.hpkeInfo)
        self.recoveryPublicKey = recoveryPublicKey
        sealedKey = try sender.seal(key.material, authenticating: recoveryPublicKey)
        encapsulatedKey = sender.encapsulatedKey
    }

    init(recoveryPublicKey: Data, encapsulatedKey: Data, sealedKey: Data) {
        self.recoveryPublicKey = recoveryPublicKey
        self.encapsulatedKey = encapsulatedKey
        self.sealedKey = sealedKey
    }

    /// Opens it with the 24 words. Throws `wrongRecoverySecret` for words
    /// it wasn't sealed to, `invalidStoredKey` when it's damaged.
    public func open(with secret: RecoverySecret) throws -> SessionSpaceKey {
        guard secret.keyAgreementPublicKey == recoveryPublicKey else { throw MindCryptoError.wrongRecoverySecret }
        do {
            var recipient = try HPKE.Recipient(privateKey: secret.keyAgreementKey, ciphersuite: JournalBackup.ciphersuite,
                                               info: Self.hpkeInfo, encapsulatedKey: encapsulatedKey)
            return try SessionSpaceKey(material: try recipient.open(sealedKey, authenticating: recoveryPublicKey))
        } catch {
            throw MindCryptoError.invalidStoredKey
        }
    }

    /// As stored: JSON with sorted keys.
    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(self)
    }

    public init(encoded data: Data) throws {
        self = try JSONDecoder().decode(Self.self, from: data)
    }
}
