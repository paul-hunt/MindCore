// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// One entry in the append-only, hash-chained, device-signed device list (PROJECT.md §5.4).
///
/// Which optional fields are present depends on `action`. Device names, models
/// and capabilities are only ever in `encryptedDetails`.
public struct DeviceListEntry: Sendable, Hashable, Codable {
    public let seq: UInt64
    public let prevEntryHash: Data
    public let action: DeviceListAction
    public let subjectDeviceID: UUID?
    public let subjectSigningPublicKey: Data?
    public let subjectKeyAgreementPublicKey: Data?
    /// For `genesis` and `rotateRecovery`.
    public let recoverySigningPublicKey: Data?
    /// For `genesis` (always 1) and `rotateEpoch`.
    public let epochNumber: UInt32?
    /// For `genesis` and `rotateEpoch`: `KeyEpoch.commitment` of the epoch.
    public let epochCommitment: Data?
    /// For `revokeDevice`: last `deviceSeq` accepted from the revoked device.
    public let revokedAfterDeviceSeq: UInt64?
    /// The signing device, or `nil` when signed by the recovery signing key.
    public let signerDeviceID: UUID?
    public let timestamp: Date
    public let encryptedDetails: Data?
    public let signature: Data

    public init(
        seq: UInt64,
        prevEntryHash: Data,
        action: DeviceListAction,
        subjectDeviceID: UUID? = nil,
        subjectSigningPublicKey: Data? = nil,
        subjectKeyAgreementPublicKey: Data? = nil,
        recoverySigningPublicKey: Data? = nil,
        epochNumber: UInt32? = nil,
        epochCommitment: Data? = nil,
        revokedAfterDeviceSeq: UInt64? = nil,
        signerDeviceID: UUID?,
        timestamp: Date,
        encryptedDetails: Data? = nil,
        signature: Data
    ) {
        self.seq = seq
        self.prevEntryHash = prevEntryHash
        self.action = action
        self.subjectDeviceID = subjectDeviceID
        self.subjectSigningPublicKey = subjectSigningPublicKey
        self.subjectKeyAgreementPublicKey = subjectKeyAgreementPublicKey
        self.recoverySigningPublicKey = recoverySigningPublicKey
        self.epochNumber = epochNumber
        self.epochCommitment = epochCommitment
        self.revokedAfterDeviceSeq = revokedAfterDeviceSeq
        self.signerDeviceID = signerDeviceID
        self.timestamp = timestamp
        self.encryptedDetails = encryptedDetails
        self.signature = signature
    }

    /// `prevEntryHash` of the genesis entry.
    public static let genesisPrevHash = Data(count: 32)

    /// The bytes the signer signs: every field except the signature, in a
    /// fixed, unambiguous encoding, with the account bound in so an entry
    /// can't be replayed into another account's list.
    public func signedContent(accountID: UUID) -> Data {
        var data = Data()
        data.appendLengthPrefixed(Data("milliMind.v1.device-list-entry".utf8))
        data.append(accountID.rawBytes)
        data.appendBigEndian(seq)
        data.appendLengthPrefixed(prevEntryHash)
        data.appendLengthPrefixed(Data(action.rawValue.utf8))
        data.appendOptional(subjectDeviceID) { $0.append($1.rawBytes) }
        data.appendOptional(subjectSigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(subjectKeyAgreementPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(recoverySigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(epochNumber) { $0.appendBigEndian($1) }
        data.appendOptional(epochCommitment) { $0.appendLengthPrefixed($1) }
        data.appendOptional(revokedAfterDeviceSeq) { $0.appendBigEndian($1) }
        data.appendOptional(signerDeviceID) { $0.append($1.rawBytes) }
        data.appendBigEndian(Self.milliseconds(timestamp))
        data.appendOptional(encryptedDetails) { $0.appendLengthPrefixed($1) }
        return data
    }

    /// SHA-256 of the signed content: the entry's identity and the next
    /// entry's `prevEntryHash`. The signature is left out, so re-encoding a
    /// valid ECDSA signature can't make an entry look like a different one.
    public func hash(accountID: UUID) -> Data {
        Data(SHA256.hash(data: signedContent(accountID: accountID)))
    }

    /// The subject's public keys, when the entry carries a complete set.
    public var subjectKeys: DevicePublicKeys? {
        guard let subjectDeviceID, let subjectSigningPublicKey, let subjectKeyAgreementPublicKey else { return nil }
        return DevicePublicKeys(deviceID: subjectDeviceID, signingKey: subjectSigningPublicKey, keyAgreementKey: subjectKeyAgreementPublicKey)
    }

    /// The same entry with a signature.
    func signed(_ signature: Data) -> DeviceListEntry {
        DeviceListEntry(
            seq: seq, prevEntryHash: prevEntryHash, action: action,
            subjectDeviceID: subjectDeviceID, subjectSigningPublicKey: subjectSigningPublicKey,
            subjectKeyAgreementPublicKey: subjectKeyAgreementPublicKey,
            recoverySigningPublicKey: recoverySigningPublicKey,
            epochNumber: epochNumber, epochCommitment: epochCommitment,
            revokedAfterDeviceSeq: revokedAfterDeviceSeq, signerDeviceID: signerDeviceID,
            timestamp: timestamp, encryptedDetails: encryptedDetails, signature: signature
        )
    }

    /// Timestamps are signed at millisecond precision.
    static func milliseconds(_ date: Date) -> Int64 {
        Int64((date.timeIntervalSince1970 * 1000).rounded())
    }

    /// `date` truncated to whole milliseconds, so it survives encoding.
    static func wholeMilliseconds(_ date: Date) -> Date {
        Date(timeIntervalSince1970: Double(milliseconds(date)) / 1000)
    }
}
