// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The current epoch's keys wrapped under the recovery secret (PROJECT.md
/// §5.7), stored on the server so a person who has lost every device can get
/// back into their journal with the 24 words.
///
/// AES-256-GCM under `RecoverySecret.keyEncryptionKey`, with the account and
/// epoch number bound in as associated data. Rewrapped on every epoch
/// rotation (§5.2). Like a key envelope, it says nothing about who made it: a
/// recovering device trusts the keys inside only after checking
/// `KeyEpoch.commitment` against the verified device list.
public struct RecoveryEnvelope: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let epochNumber: UInt32
    /// AES-GCM combined box: nonce, ciphertext, tag.
    public let sealedBox: Data

    static let label = Data("milliMind recovery envelope v1".utf8)
    static let keySize = 32

    public init(accountID: UUID, epochNumber: UInt32, sealedBox: Data) {
        self.accountID = accountID
        self.epochNumber = epochNumber
        self.sealedBox = sealedBox
    }

    /// Wraps `epoch` under the recovery secret.
    public static func seal(_ epoch: KeyEpoch, accountID: UUID, with secret: RecoverySecret) throws -> RecoveryEnvelope {
        guard let sessionKey = epoch.sessionKey else { throw MindCryptoError.sessionKeyUnavailable }
        var plaintext = Data()
        plaintext.appendBigEndian(epoch.number)
        epoch.rootKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        sessionKey.withUnsafeBytes { plaintext.append(contentsOf: $0) }
        let box = try AES.GCM.seal(
            plaintext,
            using: secret.keyEncryptionKey,
            authenticating: associatedData(accountID: accountID, epochNumber: epoch.number)
        )
        guard let combined = box.combined else { throw MindCryptoError.invalidRecoveryEnvelope }
        return RecoveryEnvelope(accountID: accountID, epochNumber: epoch.number, sealedBox: combined)
    }

    /// Unwraps the epoch with the recovery secret.
    public func open(with secret: RecoverySecret) throws -> KeyEpoch {
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: sealedBox)
            plaintext = try AES.GCM.open(
                box,
                using: secret.keyEncryptionKey,
                authenticating: Self.associatedData(accountID: accountID, epochNumber: epochNumber)
            )
        } catch {
            throw MindCryptoError.invalidRecoveryEnvelope
        }
        guard plaintext.count == 4 + 2 * Self.keySize else { throw MindCryptoError.invalidRecoveryEnvelope }
        let bytes = [UInt8](plaintext)
        let number = bytes[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard number == epochNumber else { throw MindCryptoError.invalidRecoveryEnvelope }
        return KeyEpoch(
            number: number,
            rootKey: SymmetricKey(data: bytes[4..<36]),
            sessionKey: SymmetricKey(data: bytes[36..<68])
        )
    }

    static func associatedData(accountID: UUID, epochNumber: UInt32) -> Data {
        var data = Data()
        data.appendLengthPrefixed(label)
        data.append(accountID.rawBytes)
        data.appendBigEndian(epochNumber)
        return data
    }
}
