// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device's signed statement of how far it has verified every author's
/// hash chain (SECURITY_DESIGN.md §8).
///
/// It travels as an ordinary sync record (type `recordType`) in the signer's
/// own chain, so the server can't tell it from an entry. Readers compare it
/// with what they have: a trusted device that has verified more of an
/// author's chain than the server has shown this one proves that the server
/// is holding the rest back; one that has verified a different envelope at
/// the same position proves a fork.
///
/// `throughServerSeq` is where the signer's pull had reached when it signed.
/// The signer had been shown everything the server held up to there, so an
/// author whose next envelope was stored at or before it, but which the
/// signer hasn't verified, was withheld from the signer. The author itself
/// can tell, from the `serverSeq` its push was given: that's how two devices
/// notice the server keeping one's changes from the other.
///
/// The hybrid signature (ECDSA and ML-DSA-65, SECURITY_DESIGN.md §9.2) covers
/// every chain position, and so, through the hash chains, every record
/// before them: a post-quantum signature over many records at once, where
/// each envelope's own signature is ECDSA only.
public struct CheckpointRecord: Sendable, Hashable, Codable {
    /// `SyncRecord.recordType` for a checkpoint. Older apps skip it.
    public static let recordType = "syncCheckpoint"
    public static let schemaVersion: UInt16 = 1

    public let accountID: UUID
    public let signerDeviceID: UUID
    /// The device list the signer had verified.
    public let deviceListHead: DeviceListHead
    /// The signer's pull cursor when it signed.
    public let throughServerSeq: UInt64
    /// Each author's last verified position, ordered by author ID. The
    /// signer's own is the envelope just before the one carrying this record.
    public let positions: [SyncCheckpoint]
    /// Hybrid signature (`HybridPublicKey`) by the signer's device keys.
    public let signature: Data

    static let label = Data("milliMind.v2.checkpoint".utf8)

    public init(accountID: UUID, signerDeviceID: UUID, deviceListHead: DeviceListHead, throughServerSeq: UInt64, positions: [SyncCheckpoint], signature: Data) {
        self.accountID = accountID
        self.signerDeviceID = signerDeviceID
        self.deviceListHead = deviceListHead
        self.throughServerSeq = throughServerSeq
        self.positions = positions
        self.signature = signature
    }

    /// Signs this device's view of every chain.
    ///
    /// - Parameter positions: every author's last verified position,
    ///   including this device's own last envelope if it has written any.
    public static func make(
        throughServerSeq: UInt64,
        positions: [SyncCheckpoint],
        list: VerifiedDeviceList,
        identity: DeviceIdentity
    ) throws -> CheckpointRecord {
        let sorted = positions.sorted { $0.authorDeviceID.uuidString < $1.authorDeviceID.uuidString }
        let unsigned = CheckpointRecord(
            accountID: list.accountID, signerDeviceID: identity.deviceID, deviceListHead: list.head,
            throughServerSeq: throughServerSeq, positions: sorted, signature: Data()
        )
        let signature = try identity.hybridSigningKey.signature(for: unsigned.signedContent)
        return CheckpointRecord(
            accountID: unsigned.accountID, signerDeviceID: unsigned.signerDeviceID, deviceListHead: unsigned.deviceListHead,
            throughServerSeq: throughServerSeq, positions: sorted, signature: signature
        )
    }

    /// Whether the author of the envelope with `header` signed this, as a
    /// device this list trusted when it was signed, and its own position is
    /// the one that envelope follows on from.
    ///
    /// A removed device's checkpoint counts only inside an envelope at or
    /// before its signed cutoff (`RevokedDevice.lastAcceptedDeviceSeq`):
    /// the head it names is its own choice, so on its own it would let a
    /// removed device sign new checkpoints at any time (security review
    /// finding 8). `EnvelopeReader` refuses such envelopes already, and holds
    /// those below the cutoff until the chain reaches the envelope the
    /// revocation names by hash (`.held`); this keeps the record's own
    /// check from relying on that.
    public func isValid(in list: VerifiedDeviceList, header: EnvelopeHeader) -> Bool {
        guard accountID == list.accountID, signerDeviceID == header.authorDeviceID, list.contains(deviceListHead),
              Set(positions.map(\.authorDeviceID)).count == positions.count,
              positions.allSatisfy({ $0.deviceSeq >= 1 && $0.envelopeHash.count == 32 })
        else { return false }
        let own = positions.first { $0.authorDeviceID == signerDeviceID }
        if header.deviceSeq > 1 {
            guard own == SyncCheckpoint(authorDeviceID: signerDeviceID, deviceSeq: header.deviceSeq - 1, envelopeHash: header.prevEnvelopeHash) else { return false }
        } else if own != nil {
            return false
        }
        let signingKey: HybridPublicKey
        if let keys = list.authorizedKeys(for: signerDeviceID) {
            signingKey = keys.hybridSigningKey
        } else if let revoked = list.revoked[signerDeviceID], revoked.revokedAtSeq > deviceListHead.seq,
                  header.deviceSeq <= revoked.lastAcceptedDeviceSeq {
            signingKey = revoked.keys.hybridSigningKey
        } else {
            return false
        }
        return signingKey.isValidSignature(signature, for: signedContent)
    }

    /// The bytes the signer signs.
    public var signedContent: Data {
        var data = Self.label
        data.append(1)
        data.append(accountID.rawBytes)
        data.append(signerDeviceID.rawBytes)
        data.appendBigEndian(deviceListHead.seq)
        data.appendLengthPrefixed(deviceListHead.entryHash)
        data.appendBigEndian(throughServerSeq)
        data.appendBigEndian(UInt32(positions.count))
        for position in positions {
            data.append(position.authorDeviceID.rawBytes)
            data.appendBigEndian(position.deviceSeq)
            data.appendLengthPrefixed(position.envelopeHash)
        }
        return data
    }

    /// The record's payload inside a `SyncRecord`.
    public func payload() throws -> Data {
        try SyncRecord.encoder.encode(self)
    }

    public static func decode(_ payload: Data) throws -> CheckpointRecord {
        try JSONDecoder().decode(CheckpointRecord.self, from: payload)
    }
}
