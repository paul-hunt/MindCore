// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The current epoch's keys locked to the recovery secret (PROJECT.md §5.7),
/// stored on the server so a person who has lost every device can get back
/// into their journal with the 24 words.
///
/// Version 2 (current): HPKE base mode (DHKEM(P-256, HKDF-SHA256),
/// AES-256-GCM) to the recovery public key in `certificate`, so any trusted
/// device can lock a new epoch after a rotation. Version 1 (the first
/// TestFlight builds): AES-256-GCM under `RecoverySecret.keyEncryptionKey`,
/// which only the secret's holder could write; still opened, never made.
///
/// Either way the account and epoch are bound in as associated data, and the
/// envelope says nothing about who made it: a recovering device trusts the
/// keys only after checking `KeyEpoch.commitment` against the device list.
public struct RecoveryEnvelope: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let epochNumber: UInt32
    /// Version 2: the HPKE ciphertext. Version 1: AES-GCM combined box.
    public let sealedBox: Data
    /// Version 2 only: HPKE encapsulated key.
    public let encapsulatedKey: Data?
    /// Version 2 only: the recovery public key it's locked to, certified.
    public let certificate: RecoveryKeyCertificate?

    static let label = Data("milliMind recovery envelope v1".utf8)
    static let hpkeInfo = Data("milliMind recovery envelope v2".utf8)
    static let ciphersuite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
    static let keySize = 32

    public init(accountID: UUID, epochNumber: UInt32, sealedBox: Data, encapsulatedKey: Data? = nil, certificate: RecoveryKeyCertificate? = nil) {
        self.accountID = accountID
        self.epochNumber = epochNumber
        self.sealedBox = sealedBox
        self.encapsulatedKey = encapsulatedKey
        self.certificate = certificate
    }

    /// Locks `epoch` to the certified recovery public key. Check the
    /// certificate against the verified device list first.
    public static func seal(_ epoch: KeyEpoch, to certificate: RecoveryKeyCertificate) throws -> RecoveryEnvelope {
        guard let publicKey = try? P256.KeyAgreement.PublicKey(compressedRepresentation: certificate.keyAgreementPublicKey) else {
            throw MindCryptoError.invalidPublicKey
        }
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: ciphersuite, info: hpkeInfo)
        let ciphertext = try sender.seal(try plaintext(epoch), authenticating: associatedData(accountID: certificate.accountID, epochNumber: epoch.number))
        return RecoveryEnvelope(accountID: certificate.accountID, epochNumber: epoch.number, sealedBox: ciphertext, encapsulatedKey: sender.encapsulatedKey, certificate: certificate)
    }

    /// Version 1, as the first TestFlight builds made it. Kept so tests can
    /// prove those envelopes still open; the app never makes one now.
    package static func sealVersion1(_ epoch: KeyEpoch, accountID: UUID, with secret: RecoverySecret) throws -> RecoveryEnvelope {
        let box = try AES.GCM.seal(try plaintext(epoch), using: secret.keyEncryptionKey, authenticating: associatedData(accountID: accountID, epochNumber: epoch.number))
        guard let combined = box.combined else { throw MindCryptoError.invalidRecoveryEnvelope }
        return RecoveryEnvelope(accountID: accountID, epochNumber: epoch.number, sealedBox: combined)
    }

    /// Unlocks the epoch with the recovery secret.
    public func open(with secret: RecoverySecret) throws -> KeyEpoch {
        let plaintext: Data
        do {
            if let encapsulatedKey {
                var recipient = try HPKE.Recipient(privateKey: secret.keyAgreementKey, ciphersuite: Self.ciphersuite, info: Self.hpkeInfo, encapsulatedKey: encapsulatedKey)
                plaintext = try recipient.open(sealedBox, authenticating: Self.associatedData(accountID: accountID, epochNumber: epochNumber))
            } else {
                plaintext = try AES.GCM.open(AES.GCM.SealedBox(combined: sealedBox), using: secret.keyEncryptionKey, authenticating: Self.associatedData(accountID: accountID, epochNumber: epochNumber))
            }
        } catch {
            throw MindCryptoError.invalidRecoveryEnvelope
        }
        guard plaintext.count == 4 + 2 * Self.keySize else { throw MindCryptoError.invalidRecoveryEnvelope }
        let bytes = [UInt8](plaintext)
        let number = bytes[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard number == epochNumber else { throw MindCryptoError.invalidRecoveryEnvelope }
        return KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[4..<36]), sessionKey: SymmetricKey(data: bytes[36..<68]))
    }

    static func plaintext(_ epoch: KeyEpoch) throws -> Data {
        guard let sessionKey = epoch.sessionKey else { throw MindCryptoError.sessionKeyUnavailable }
        var plaintext = Data()
        plaintext.appendBigEndian(epoch.number)
        epoch.rootKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        sessionKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        return plaintext
    }

    static func associatedData(accountID: UUID, epochNumber: UInt32) -> Data {
        var data = Data()
        data.appendLengthPrefixed(label)
        data.append(accountID.rawBytes)
        data.appendBigEndian(epochNumber)
        return data
    }
}
