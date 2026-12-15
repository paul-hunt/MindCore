// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The current epoch's keys locked to the recovery secret (SECURITY_DESIGN.md §6.3),
/// stored on the server so a person who has lost every device can get back
/// into their journal with the 24 words.
///
/// Version 3: HPKE with X-Wing (`PostQuantumKEM`) to the recovery public
/// key in `certificate`, so any trusted device can lock a new epoch after a
/// rotation, and a recording of it can't be opened by a future quantum
/// computer. (Versions 1 and 2, AES-GCM and P-256 HPKE, were TestFlight
/// only; those accounts were reset.)
///
/// The account and epoch are bound in as associated data, and the envelope
/// says nothing about who made it: a recovering device trusts the keys only
/// after checking both its commitments against the device list.
public struct RecoveryEnvelope: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let epochNumber: UInt32
    /// The HPKE ciphertext.
    public let sealedBox: Data
    /// The X-Wing encapsulation (1,120 bytes).
    public let encapsulatedKey: Data
    /// The recovery public key it's locked to, certified.
    public let certificate: RecoveryKeyCertificate

    static let label = Data("milliMind recovery envelope v1".utf8)
    static let hpkeInfo = Data("milliMind recovery envelope v3".utf8)
    static let keySize = 32

    public init(accountID: UUID, epochNumber: UInt32, sealedBox: Data, encapsulatedKey: Data, certificate: RecoveryKeyCertificate) {
        self.accountID = accountID
        self.epochNumber = epochNumber
        self.sealedBox = sealedBox
        self.encapsulatedKey = encapsulatedKey
        self.certificate = certificate
    }

    /// Locks `epoch` to the certified recovery public key, unchecked.
    /// Outside MindCore, seal with `seal(_:to:verifiedBy:)` (MindSync),
    /// which checks the certificate and the epoch against the verified
    /// device list first (external review MC-020).
    package static func seal(_ epoch: KeyEpoch, to certificate: RecoveryKeyCertificate) throws -> RecoveryEnvelope {
        let sealed = try PostQuantumKEM.seal(try plaintext(epoch), to: certificate.envelopePublicKey, info: hpkeInfo,
                                             authenticating: associatedData(accountID: certificate.accountID, epochNumber: epoch.number))
        return RecoveryEnvelope(accountID: certificate.accountID, epochNumber: epoch.number, sealedBox: sealed.ciphertext,
                                encapsulatedKey: sealed.encapsulatedKey, certificate: certificate)
    }

    /// Unlocks the epoch with the recovery secret.
    public func open(with secret: RecoverySecret) throws -> KeyEpoch {
        let plaintext: Data
        do {
            plaintext = try PostQuantumKEM.open(sealedBox, encapsulatedKey: encapsulatedKey, with: secret.envelopeKey, info: Self.hpkeInfo,
                                                authenticating: Self.associatedData(accountID: accountID, epochNumber: epochNumber))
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
