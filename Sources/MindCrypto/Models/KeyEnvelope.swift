// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// An epoch's root and Session keys wrapped to one device's key-agreement key
/// (PROJECT.md §5.2, §5.5 step 5).
///
/// HPKE base mode (RFC 9180) with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and
/// AES-256-GCM. The account, recipient device and epoch number are bound in
/// as associated data, so an envelope can't be passed off as another's.
///
/// An envelope says nothing about who made it. The recipient trusts the keys
/// inside only after checking `KeyEpoch.commitment` against the epoch's
/// commitment in its own verified device list.
public struct KeyEnvelope: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let recipientDeviceID: UUID
    public let epochNumber: UInt32
    public let encapsulatedKey: Data
    public let ciphertext: Data

    static let ciphersuite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
    static let info = Data("milliMind key envelope v1".utf8)
    static let keySize = 32

    /// Wraps `epoch` to `recipient`.
    public static func seal(_ epoch: KeyEpoch, accountID: UUID, to recipient: DevicePublicKeys) throws -> KeyEnvelope {
        guard let publicKey = try? P256.KeyAgreement.PublicKey(compressedRepresentation: recipient.keyAgreementKey) else {
            throw MindCryptoError.invalidPublicKey
        }
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: ciphersuite, info: info)
        guard let sessionKey = epoch.sessionKey else { throw MindCryptoError.sessionKeyUnavailable }
        var plaintext = Data()
        plaintext.appendBigEndian(epoch.number)
        epoch.rootKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        sessionKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        let ciphertext = try sender.seal(plaintext, authenticating: associatedData(accountID: accountID, recipientDeviceID: recipient.deviceID, epochNumber: epoch.number))
        return KeyEnvelope(accountID: accountID, recipientDeviceID: recipient.deviceID, epochNumber: epoch.number, encapsulatedKey: sender.encapsulatedKey, ciphertext: ciphertext)
    }

    /// Unwraps the epoch with this device's identity.
    public func open(with identity: DeviceIdentity) throws -> KeyEpoch {
        guard identity.deviceID == recipientDeviceID else { throw MindCryptoError.invalidKeyEnvelope }
        let plaintext: Data
        do {
            var recipient = try identity.keyAgreementKey.recipient(ciphersuite: Self.ciphersuite, info: Self.info, encapsulatedKey: encapsulatedKey)
            plaintext = try recipient.open(ciphertext, authenticating: Self.associatedData(accountID: accountID, recipientDeviceID: recipientDeviceID, epochNumber: epochNumber))
        } catch {
            throw MindCryptoError.invalidKeyEnvelope
        }
        guard plaintext.count == 4 + 2 * Self.keySize else { throw MindCryptoError.invalidKeyEnvelope }
        let bytes = [UInt8](plaintext)
        let number = bytes[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard number == epochNumber else { throw MindCryptoError.invalidKeyEnvelope }
        return KeyEpoch(
            number: number,
            rootKey: SymmetricKey(data: bytes[4..<36]),
            sessionKey: SymmetricKey(data: bytes[36..<68])
        )
    }

    static func associatedData(accountID: UUID, recipientDeviceID: UUID, epochNumber: UInt32) -> Data {
        var data = Data()
        data.appendLengthPrefixed(info)
        data.append(accountID.rawBytes)
        data.append(recipientDeviceID.rawBytes)
        data.appendBigEndian(epochNumber)
        return data
    }
}
