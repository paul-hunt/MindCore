// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// An epoch's root and Session keys wrapped to one device's envelope key
/// (SECURITY_DESIGN.md §2.4).
///
/// Version 2: HPKE with X-Wing (`PostQuantumKEM`), so a recording of it
/// can't be opened by a future quantum computer (SECURITY_DESIGN.md §9.1). The account, recipient device and epoch number are bound in
/// as associated data, so an envelope can't be passed off as another's.
///
/// An envelope says nothing about who made it. The recipient trusts the keys
/// inside only after checking `KeyEpoch.commitment` and `sessionKeyCommitment` against the epoch's
/// commitments in its own verified device list (`VerifiedDeviceList.confirms`).
public struct KeyEnvelope: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let recipientDeviceID: UUID
    public let epochNumber: UInt32
    public let encapsulatedKey: Data
    public let ciphertext: Data

    static let info = Data("milliMind key envelope v2".utf8)
    static let keySize = 32

    /// Wraps `epoch` to `recipient`.
    public static func seal(_ epoch: KeyEpoch, accountID: UUID, to recipient: DevicePublicKeys) throws -> KeyEnvelope {
        guard let sessionKey = epoch.sessionKey else { throw MindCryptoError.sessionKeyUnavailable }
        var plaintext = Data()
        plaintext.appendBigEndian(epoch.number)
        epoch.rootKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        sessionKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        let sealed = try PostQuantumKEM.seal(plaintext, to: recipient.envelopeKey, info: info,
                                             authenticating: associatedData(accountID: accountID, recipientDeviceID: recipient.deviceID, epochNumber: epoch.number))
        return KeyEnvelope(accountID: accountID, recipientDeviceID: recipient.deviceID, epochNumber: epoch.number, encapsulatedKey: sealed.encapsulatedKey, ciphertext: sealed.ciphertext)
    }

    /// Unwraps the epoch with this device's identity.
    public func open(with identity: DeviceIdentity) throws -> KeyEpoch {
        guard identity.deviceID == recipientDeviceID else { throw MindCryptoError.invalidKeyEnvelope }
        let plaintext: Data
        do {
            plaintext = try PostQuantumKEM.open(ciphertext, encapsulatedKey: encapsulatedKey, with: identity.envelopeKey.privateKey, info: Self.info,
                                                authenticating: Self.associatedData(accountID: accountID, recipientDeviceID: recipientDeviceID, epochNumber: epochNumber))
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
