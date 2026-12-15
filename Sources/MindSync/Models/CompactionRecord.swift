// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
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

    /// Whether a device this list trusts **now** made it, for epochs the
    /// list has, from a list this device's own one extends.
    ///
    /// Not "trusted when it was signed": the signer picks the head it names,
    /// so a removed device could sign a new compaction at any time by naming
    /// a head from before its removal, and make a device reading from
    /// scratch start every chain at anchors of its choosing (security
    /// review finding 8). A compaction whose signer is later removed stops
    /// checking out; a device that verified it while the signer was
    /// trusted can sign the same one again (`resigned(by:list:vouchedStatement:)`).
    public func isValid(in list: VerifiedDeviceList) -> Bool {
        guard let keys = list.authorizedKeys(for: signerDeviceID) else { return false }
        return isWellFormed(in: list) && keys.hybridSigningKey.isValidSignature(signature, for: signedContent)
    }

    /// The same compaction signed by `identity`, a device `list` trusts:
    /// for when the device that signed it has since been removed.
    ///
    /// - Parameter vouchedStatement: the `statement` this device kept when
    ///   it verified the compaction while its signer was trusted. Nothing
    ///   else is signed again (external review MC-029).
    /// - Throws: `MindSyncError.notVouched` if this isn't that compaction,
    ///   or if signed by `identity` it wouldn't be valid in `list`.
    public func resigned(by identity: DeviceIdentity, list: VerifiedDeviceList, vouchedStatement: Data) throws -> CompactionRecord {
        guard accountID == list.accountID, statement == vouchedStatement else { throw MindSyncError.notVouched }
        let record = try Self.make(retireBelowEpoch: retireBelowEpoch, throughServerSeq: throughServerSeq, anchors: anchors, list: list, identity: identity)
        guard record.isValid(in: list) else { throw MindSyncError.notVouched }
        return record
    }

    /// What the compaction says, apart from who signed it: its retired
    /// epoch, extent and anchors. A device keeps this for the compaction it
    /// verified, to know the same one when it sees it again.
    public var statement: Data {
        var data = Data()
        data.append(accountID.rawBytes)
        data.appendBigEndian(retireBelowEpoch)
        data.appendBigEndian(throughServerSeq)
        data.appendBigEndian(UInt32(anchors.count))
        for anchor in anchors {
            data.append(anchor.authorDeviceID.rawBytes)
            data.appendBigEndian(anchor.deviceSeq)
            data.appendLengthPrefixed(anchor.envelopeHash)
        }
        return Data(SHA256.hash(data: data))
    }

    private func isWellFormed(in list: VerifiedDeviceList) -> Bool {
        accountID == list.accountID && list.contains(deviceListHead)
            && retireBelowEpoch >= 2 && retireBelowEpoch <= list.currentEpoch
            && (list.epochStartSeqs[retireBelowEpoch].map { $0 <= deviceListHead.seq } ?? false)
            && Set(anchors.map(\.authorDeviceID)).count == anchors.count
            && anchors.allSatisfy { $0.deviceSeq >= 1 && $0.envelopeHash.count == 32 && Self.isMember($0, of: list) }
    }

    /// An anchor belongs to a device the list has trusted, and a removed
    /// one's lies no later than the envelope its revocation kept (external
    /// review MC-033): a reader starting there would refuse everything after
    /// it, so the history it vouches for would be unreadable.
    private static func isMember(_ anchor: SyncCheckpoint, of list: VerifiedDeviceList) -> Bool {
        if list.devices[anchor.authorDeviceID] != nil { return true }
        guard let revoked = list.revoked[anchor.authorDeviceID] else { return false }
        if anchor.deviceSeq == revoked.lastAcceptedDeviceSeq { return anchor.envelopeHash == revoked.lastAcceptedEnvelopeHash }
        return anchor.deviceSeq < revoked.lastAcceptedDeviceSeq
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
