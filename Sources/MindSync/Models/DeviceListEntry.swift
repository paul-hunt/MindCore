// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// One entry in the append-only, hash-chained, device-signed device list (SECURITY_DESIGN.md §4.1).
///
/// Version 2 (SECURITY_DESIGN.md §9): devices carry ML-DSA-65 and X-Wing
/// keys beside their P-256 ones, the recovery key has an ML-DSA-65 half, and
/// `signature` is hybrid (`HybridPublicKey`): ECDSA then ML-DSA, both checked.
///
/// Version 3 (SECURITY_DESIGN.md §4.1, §4.4): an entry that introduces a
/// recovery key (`genesis`, `rotateRecovery`) also carries
/// `recoverySignature`, a hybrid signature by that recovery key, so only
/// someone holding the words can put their key in a list; and epochs are
/// committed to by both keys (`sessionKeyCommitment`). Version 2 lists
/// were TestFlight only; those accounts were reset.
///
/// Version 4 (SECURITY_DESIGN.md §4.1, §4.3, §4.6): a device's keys include
/// its membership key (`subjectMembership…`), which alone signs that
/// device's `addDevice`, `revokeDevice` and `rotateRecovery` entries and
/// needs the device owner to use; and `revokeDevice` binds the hash of the
/// last envelope it keeps (`revokedAfterEnvelopeHash`), not only its
/// position. Version 3 lists were TestFlight only; the server held none
/// when version 4 came in.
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
    /// Raw ML-DSA-65 public key, with the subject's other keys.
    public let subjectPostQuantumSigningPublicKey: Data?
    /// Raw X-Wing public key, with the subject's other keys.
    public let subjectEnvelopePublicKey: Data?
    /// The subject's membership key, P-256 half, with its other keys.
    public let subjectMembershipSigningPublicKey: Data?
    /// The subject's membership key, ML-DSA-65 half, with its other keys.
    public let subjectMembershipPostQuantumSigningPublicKey: Data?
    /// For `genesis` and `rotateRecovery`: the recovery signing key's P-256 half.
    public let recoverySigningPublicKey: Data?
    /// For `genesis` and `rotateRecovery`: its ML-DSA-65 half.
    public let recoveryPostQuantumSigningPublicKey: Data?
    /// For `genesis` (always 1) and `rotateEpoch`.
    public let epochNumber: UInt32?
    /// For `genesis` and `rotateEpoch`: `KeyEpoch.commitment` of the epoch.
    public let epochCommitment: Data?
    /// For `genesis` and `rotateEpoch`: `KeyEpoch.sessionKeyCommitment` of the epoch.
    public let sessionKeyCommitment: Data?
    /// For `revokeDevice`: last `deviceSeq` accepted from the revoked device.
    public let revokedAfterDeviceSeq: UInt64?
    /// For `revokeDevice`: the hash of that envelope (32 zero bytes when
    /// none is kept), so no other envelope can take its place.
    public let revokedAfterEnvelopeHash: Data?
    /// The signing device, or `nil` when signed by the recovery signing key.
    public let signerDeviceID: UUID?
    public let timestamp: Date
    public let encryptedDetails: Data?
    /// For `genesis` and `rotateRecovery`: a hybrid signature by the recovery
    /// key the entry introduces, over `recoveryProofContent` (proof that the
    /// author held the words). Like `signature`, not part of the hash.
    public let recoverySignature: Data?
    public let signature: Data

    public init(
        seq: UInt64,
        prevEntryHash: Data,
        action: DeviceListAction,
        subjectDeviceID: UUID? = nil,
        subjectSigningPublicKey: Data? = nil,
        subjectKeyAgreementPublicKey: Data? = nil,
        subjectPostQuantumSigningPublicKey: Data? = nil,
        subjectEnvelopePublicKey: Data? = nil,
        subjectMembershipSigningPublicKey: Data? = nil,
        subjectMembershipPostQuantumSigningPublicKey: Data? = nil,
        recoverySigningPublicKey: Data? = nil,
        recoveryPostQuantumSigningPublicKey: Data? = nil,
        epochNumber: UInt32? = nil,
        epochCommitment: Data? = nil,
        sessionKeyCommitment: Data? = nil,
        revokedAfterDeviceSeq: UInt64? = nil,
        revokedAfterEnvelopeHash: Data? = nil,
        signerDeviceID: UUID?,
        timestamp: Date,
        encryptedDetails: Data? = nil,
        recoverySignature: Data? = nil,
        signature: Data
    ) {
        self.seq = seq
        self.prevEntryHash = prevEntryHash
        self.action = action
        self.subjectDeviceID = subjectDeviceID
        self.subjectSigningPublicKey = subjectSigningPublicKey
        self.subjectKeyAgreementPublicKey = subjectKeyAgreementPublicKey
        self.subjectPostQuantumSigningPublicKey = subjectPostQuantumSigningPublicKey
        self.subjectEnvelopePublicKey = subjectEnvelopePublicKey
        self.subjectMembershipSigningPublicKey = subjectMembershipSigningPublicKey
        self.subjectMembershipPostQuantumSigningPublicKey = subjectMembershipPostQuantumSigningPublicKey
        self.recoverySigningPublicKey = recoverySigningPublicKey
        self.recoveryPostQuantumSigningPublicKey = recoveryPostQuantumSigningPublicKey
        self.epochNumber = epochNumber
        self.epochCommitment = epochCommitment
        self.sessionKeyCommitment = sessionKeyCommitment
        self.revokedAfterDeviceSeq = revokedAfterDeviceSeq
        self.revokedAfterEnvelopeHash = revokedAfterEnvelopeHash
        self.signerDeviceID = signerDeviceID
        self.timestamp = timestamp
        self.encryptedDetails = encryptedDetails
        self.recoverySignature = recoverySignature
        self.signature = signature
    }

    /// `prevEntryHash` of the genesis entry.
    public static let genesisPrevHash = Data(count: 32)

    /// The bytes the signer signs: every field except the signature, in a
    /// fixed, unambiguous encoding, with the account bound in so an entry
    /// can't be replayed into another account's list.
    public func signedContent(accountID: UUID) -> Data {
        var data = Data()
        data.appendLengthPrefixed(Data("milliMind.v4.device-list-entry".utf8))
        data.append(accountID.rawBytes)
        data.appendBigEndian(seq)
        data.appendLengthPrefixed(prevEntryHash)
        data.appendLengthPrefixed(Data(action.rawValue.utf8))
        data.appendOptional(subjectDeviceID) { $0.append($1.rawBytes) }
        data.appendOptional(subjectSigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(subjectKeyAgreementPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(subjectPostQuantumSigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(subjectEnvelopePublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(subjectMembershipSigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(subjectMembershipPostQuantumSigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(recoverySigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(recoveryPostQuantumSigningPublicKey) { $0.appendLengthPrefixed($1) }
        data.appendOptional(epochNumber) { $0.appendBigEndian($1) }
        data.appendOptional(epochCommitment) { $0.appendLengthPrefixed($1) }
        data.appendOptional(sessionKeyCommitment) { $0.appendLengthPrefixed($1) }
        data.appendOptional(revokedAfterDeviceSeq) { $0.appendBigEndian($1) }
        data.appendOptional(revokedAfterEnvelopeHash) { $0.appendLengthPrefixed($1) }
        data.appendOptional(signerDeviceID) { $0.append($1.rawBytes) }
        data.appendBigEndian(Self.milliseconds(timestamp))
        data.appendOptional(encryptedDetails) { $0.appendLengthPrefixed($1) }
        return data
    }

    /// The bytes the introduced recovery key signs for `recoverySignature`:
    /// the signed content under its own label, so the proof can't be taken
    /// for the entry's main signature or the other way round. It covers
    /// `prevEntryHash`, and so the whole list before the entry.
    public func recoveryProofContent(accountID: UUID) -> Data {
        var data = Data()
        data.appendLengthPrefixed(Data("milliMind.v4.device-list-recovery-proof".utf8))
        data.append(signedContent(accountID: accountID))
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
        guard let subjectDeviceID, let subjectSigningPublicKey, let subjectKeyAgreementPublicKey,
              let subjectPostQuantumSigningPublicKey, let subjectEnvelopePublicKey,
              let subjectMembershipSigningPublicKey, let subjectMembershipPostQuantumSigningPublicKey
        else { return nil }
        return DevicePublicKeys(deviceID: subjectDeviceID, signingKey: subjectSigningPublicKey, keyAgreementKey: subjectKeyAgreementPublicKey,
                                postQuantumSigningKey: subjectPostQuantumSigningPublicKey, envelopeKey: subjectEnvelopePublicKey,
                                membershipSigningKey: subjectMembershipSigningPublicKey,
                                membershipPostQuantumSigningKey: subjectMembershipPostQuantumSigningPublicKey)
    }

    /// The recovery signing key, when the entry carries both halves.
    public var recoverySigningKey: HybridPublicKey? {
        guard let recoverySigningPublicKey, let recoveryPostQuantumSigningPublicKey else { return nil }
        return HybridPublicKey(classical: recoverySigningPublicKey, postQuantum: recoveryPostQuantumSigningPublicKey)
    }

    /// Whether any subject key is present.
    var hasSubjectKeys: Bool {
        subjectSigningPublicKey != nil || subjectKeyAgreementPublicKey != nil
            || subjectPostQuantumSigningPublicKey != nil || subjectEnvelopePublicKey != nil
            || subjectMembershipSigningPublicKey != nil || subjectMembershipPostQuantumSigningPublicKey != nil
    }

    /// Whether any recovery key is present.
    var hasRecoveryKey: Bool {
        recoverySigningPublicKey != nil || recoveryPostQuantumSigningPublicKey != nil
    }

    /// The same entry with a signature.
    func signed(_ signature: Data) -> DeviceListEntry {
        copy(recoverySignature: recoverySignature, signature: signature)
    }

    /// The same entry with a recovery proof (or none).
    func withRecoverySignature(_ recoverySignature: Data?) -> DeviceListEntry {
        copy(recoverySignature: recoverySignature, signature: signature)
    }

    private func copy(recoverySignature: Data?, signature: Data) -> DeviceListEntry {
        DeviceListEntry(
            seq: seq, prevEntryHash: prevEntryHash, action: action,
            subjectDeviceID: subjectDeviceID, subjectSigningPublicKey: subjectSigningPublicKey,
            subjectKeyAgreementPublicKey: subjectKeyAgreementPublicKey,
            subjectPostQuantumSigningPublicKey: subjectPostQuantumSigningPublicKey,
            subjectEnvelopePublicKey: subjectEnvelopePublicKey,
            subjectMembershipSigningPublicKey: subjectMembershipSigningPublicKey,
            subjectMembershipPostQuantumSigningPublicKey: subjectMembershipPostQuantumSigningPublicKey,
            recoverySigningPublicKey: recoverySigningPublicKey,
            recoveryPostQuantumSigningPublicKey: recoveryPostQuantumSigningPublicKey,
            epochNumber: epochNumber, epochCommitment: epochCommitment, sessionKeyCommitment: sessionKeyCommitment,
            revokedAfterDeviceSeq: revokedAfterDeviceSeq, revokedAfterEnvelopeHash: revokedAfterEnvelopeHash,
            signerDeviceID: signerDeviceID,
            timestamp: timestamp, encryptedDetails: encryptedDetails,
            recoverySignature: recoverySignature, signature: signature
        )
    }

    /// Timestamps are signed at millisecond precision. One that doesn't fit
    /// (from a hostile server: `1e308`, say) is pinned to the nearest end
    /// here, so building the signed content never stops the process, and
    /// the entry is refused before its signature is checked
    /// (`hasValidTimestamp`).
    static func milliseconds(_ date: Date) -> Int64 {
        exactMilliseconds(date) ?? (date.timeIntervalSince1970 < 0 ? .min : .max)
    }

    /// The signed milliseconds, or `nil` if they don't fit in an `Int64`.
    static func exactMilliseconds(_ date: Date) -> Int64? {
        Int64(exactly: (date.timeIntervalSince1970 * 1000).rounded())
    }

    /// Whether the timestamp can be signed as it is: an entry whose
    /// timestamp can't is invalid.
    var hasValidTimestamp: Bool {
        Self.exactMilliseconds(timestamp) != nil
    }

    /// `date` truncated to whole milliseconds, so it survives encoding.
    static func wholeMilliseconds(_ date: Date) -> Date {
        Date(timeIntervalSince1970: Double(milliseconds(date)) / 1000)
    }
}
