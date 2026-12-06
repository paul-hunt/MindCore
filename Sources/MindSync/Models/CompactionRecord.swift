// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device's signed statement that the server may delete every envelope
/// under an epoch older than `retireBelowEpoch` up to `throughServerSeq`,
/// because the device has sealed everything in them again under a newer
/// epoch (SECURITY_DESIGN.md §7.6).
///
/// Deleting a prefix of an author's chain would leave devices that read from
/// the start unable to link the rest, so the record carries an anchor for
/// every author whose chain no longer starts at its first envelope: its last
/// deleted position, as the signing device verified it. A device reading the
/// chain from scratch starts each author there instead of at the genesis
/// hash. Anchors from earlier compactions are carried forward, so the newest
/// record is enough.
public struct CompactionRecord: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let signerDeviceID: UUID
    /// The device list the signer had verified.
    public let deviceListHead: DeviceListHead
    public let retireBelowEpoch: UInt32
    public let throughServerSeq: UInt64
    /// Ordered by author ID.
    public let anchors: [SyncCheckpoint]
    /// Hybrid signature (ECDSA then ML-DSA-65, `HybridPublicKey`) by the
    /// signer's device keys: deleting history is as guarded as the device
    /// list (SECURITY_DESIGN.md §9.2).
    public let signature: Data

    static let label = Data("milliMind.v2.compaction".utf8)

    public init(accountID: UUID, signerDeviceID: UUID, deviceListHead: DeviceListHead, retireBelowEpoch: UInt32, throughServerSeq: UInt64, anchors: [SyncCheckpoint], signature: Data) {
        self.accountID = accountID
        self.signerDeviceID = signerDeviceID
        self.deviceListHead = deviceListHead
        self.retireBelowEpoch = retireBelowEpoch
        self.throughServerSeq = throughServerSeq
        self.anchors = anchors
        self.signature = signature
    }

    /// Signs a compaction with this device's key.
    public static func make(
        retireBelowEpoch: UInt32,
        throughServerSeq: UInt64,
        anchors: [SyncCheckpoint],
        list: VerifiedDeviceList,
        identity: DeviceIdentity
    ) throws -> CompactionRecord {
        let sorted = anchors.sorted { $0.authorDeviceID.uuidString < $1.authorDeviceID.uuidString }
        let unsigned = CompactionRecord(
            accountID: list.accountID, signerDeviceID: identity.deviceID, deviceListHead: list.head,
            retireBelowEpoch: retireBelowEpoch, throughServerSeq: throughServerSeq, anchors: sorted, signature: Data()
        )
        let signature = try identity.hybridSigningKey.signature(for: unsigned.signedContent)
        return CompactionRecord(
            accountID: unsigned.accountID, signerDeviceID: unsigned.signerDeviceID, deviceListHead: unsigned.deviceListHead,
            retireBelowEpoch: retireBelowEpoch, throughServerSeq: throughServerSeq, anchors: sorted, signature: signature
        )
    }

    /// Whether a device this list trusted when it was signed made it, for
    /// epochs the list has, from a list this device's own one extends.
    public func isValid(in list: VerifiedDeviceList) -> Bool {
        guard accountID == list.accountID, list.contains(deviceListHead),
              retireBelowEpoch >= 2, retireBelowEpoch <= list.currentEpoch,
              let start = list.epochStartSeqs[retireBelowEpoch], start <= deviceListHead.seq,
              Set(anchors.map(\.authorDeviceID)).count == anchors.count,
              anchors.allSatisfy({ $0.deviceSeq >= 1 && $0.envelopeHash.count == 32 })
        else { return false }
        let signingKey: HybridPublicKey
        if let keys = list.authorizedKeys(for: signerDeviceID) {
            signingKey = keys.hybridSigningKey
        } else if let revoked = list.revoked[signerDeviceID], revoked.revokedAtSeq > deviceListHead.seq {
            signingKey = revoked.keys.hybridSigningKey
        } else {
            return false
        }
        return signingKey.isValidSignature(signature, for: signedContent)
    }

    /// The bytes the signer signs. The server checks them too.
    public var signedContent: Data {
        var data = Self.label
        data.append(2)
        data.append(accountID.rawBytes)
        data.append(signerDeviceID.rawBytes)
        data.appendBigEndian(deviceListHead.seq)
        data.appendLengthPrefixed(deviceListHead.entryHash)
        data.appendBigEndian(retireBelowEpoch)
        data.appendBigEndian(throughServerSeq)
        data.appendBigEndian(UInt32(anchors.count))
        for anchor in anchors {
            data.append(anchor.authorDeviceID.rawBytes)
            data.appendBigEndian(anchor.deviceSeq)
            data.appendLengthPrefixed(anchor.envelopeHash)
        }
        return data
    }
}
