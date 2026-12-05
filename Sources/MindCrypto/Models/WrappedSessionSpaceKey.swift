// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// A copy of this device's Session space key that only the 24-word
/// recovery secret opens (SECURITY_DESIGN.md §6.4, §10.1), so encrypted backups can
/// carry sessions.
///
/// It's made while Session space is open, the only time the key is read,
/// and kept beside the sealed sessions. A backup made later, with Session
/// space locked, takes both as they are: the sessions stay sealed, and the
/// key stays sealed to the X-Wing recovery public key (`PostQuantumKEM`), as
/// backups themselves are. Copies sealed to the older P-256 recovery key
/// still open; the app replaces them the next time Session space opens.
///
/// Restoring opens it with the words, opens each session, and seals them
/// again under the new device's own key. This copy is never stored as the
/// new device's key.
public struct WrappedSessionSpaceKey: Sendable, Hashable, Codable {
    /// The recovery public key it's sealed to: X-Wing (1,216 bytes), or
    /// compressed P-256 (33) in an older copy.
    public let recoveryPublicKey: Data
    public let encapsulatedKey: Data
    public let sealedKey: Data

    static let hpkeInfo = Data("milliMind.v2.session-space-backup".utf8)
    static let legacyHPKEInfo = Data("milliMind.v1.session-space-backup".utf8)

    /// Seals `key` to the X-Wing `recoveryPublicKey`. Throws
    /// `legacyRecoveryKey` for a P-256 one.
    public init(_ key: SessionSpaceKey, recoveryPublicKey: Data) throws {
        guard !DevicePublicKeys.isWellFormedKey(recoveryPublicKey) else { throw MindCryptoError.legacyRecoveryKey }
        let sealed = try PostQuantumKEM.seal(key.material, to: recoveryPublicKey, info: Self.hpkeInfo, authenticating: recoveryPublicKey)
        self.recoveryPublicKey = recoveryPublicKey
        sealedKey = sealed.ciphertext
        encapsulatedKey = sealed.encapsulatedKey
    }

    /// Whether it's sealed to the older P-256 recovery key, and should be
    /// made again.
    public var isLegacy: Bool { DevicePublicKeys.isWellFormedKey(recoveryPublicKey) }

    init(recoveryPublicKey: Data, encapsulatedKey: Data, sealedKey: Data) {
        self.recoveryPublicKey = recoveryPublicKey
        self.encapsulatedKey = encapsulatedKey
        self.sealedKey = sealedKey
    }

    /// Opens it with the 24 words. Throws `wrongRecoverySecret` for words
    /// it wasn't sealed to, `invalidStoredKey` when it's damaged.
    public func open(with secret: RecoverySecret) throws -> SessionSpaceKey {
        let isPostQuantum = secret.envelopePublicKey == recoveryPublicKey
        guard isPostQuantum || secret.keyAgreementPublicKey == recoveryPublicKey else { throw MindCryptoError.wrongRecoverySecret }
        do {
            if isPostQuantum {
                return try SessionSpaceKey(material: try PostQuantumKEM.open(sealedKey, encapsulatedKey: encapsulatedKey, with: secret.envelopeKey,
                                                                             info: Self.hpkeInfo, authenticating: recoveryPublicKey))
            }
            var recipient = try HPKE.Recipient(privateKey: secret.keyAgreementKey, ciphersuite: JournalBackup.legacyCiphersuite,
                                               info: Self.legacyHPKEInfo, encapsulatedKey: encapsulatedKey)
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
