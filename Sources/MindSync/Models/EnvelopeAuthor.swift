// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Writes sync envelopes (SECURITY_DESIGN.md §7.1): pads and encrypts the record under
/// the epoch's record key for its type (`RecordDomains`) with the header
/// bound in, then signs header and
/// ciphertext with the device's signing key (encrypt-then-sign), chained to
/// the device's previous envelope.
///
/// It writes only what every reader will accept, checked against this
/// device's own verified device list: the device is listed with these keys,
/// no rotation is owed (after a removal, or a new recovery key while the
/// epoch predates it), the epoch is the list's current one and matches its
/// commitments, and the record names the list's head. A device whose list is
/// behind refreshes it first; one that owes a rotation finishes it first.
public enum EnvelopeAuthor {
    /// - Parameters:
    ///   - record: its `deviceListHead` must be `list.head`.
    ///   - list: this device's verified device list; the account is its.
    ///   - epoch: the list's current epoch.
    ///   - previous: this device's last envelope (its own chain position),
    ///     or `nil` for its first.
    ///   - domains: which record types go under which key; the same
    ///     `RecordDomains` this app's readers pass to `EnvelopeReader`, which
    ///     refuses a known type under any key but its own. The key is chosen
    ///     from the record's type, never by the caller.
    /// - Returns: the envelope and this device's new chain position.
    /// - Throws: `MindSyncError.notListed`, `.rotationRequired`,
    ///   `.notCurrentEpoch` or `.notListHead` if the list doesn't allow it
    ///   (external review MC-018, MC-019, MC-022).
    public static func seal(
        _ record: SyncRecord,
        list: VerifiedDeviceList,
        identity: DeviceIdentity,
        epoch: KeyEpoch,
        after previous: SyncCheckpoint?,
        domains: RecordDomains = RecordDomains()
    ) throws -> (envelope: SyncEnvelope, checkpoint: SyncCheckpoint) {
        guard list.authorizedKeys(for: identity.deviceID) == identity.publicKeys else { throw MindSyncError.notListed }
        guard !list.needsEpochRotation, !list.epochPredatesRecoveryKey else { throw MindSyncError.rotationRequired }
        guard epoch.number == list.currentEpoch, list.confirms(epoch) else { throw MindSyncError.notCurrentEpoch }
        guard record.deviceListHead == list.head else { throw MindSyncError.notListHead }
        return try seal(record, accountID: list.accountID, identity: identity, epoch: epoch, after: previous, domain: domains.sealingDomain(for: record.recordType))
    }

    /// Seals without the list's checks, after the checked `seal` above,
    /// and for tests that make envelopes no checked writer would, to see
    /// readers refuse them.
    static func seal(
        _ record: SyncRecord,
        accountID: UUID,
        identity: DeviceIdentity,
        epoch: KeyEpoch,
        after previous: SyncCheckpoint?,
        domain: KeyDomain = .journalRecords
    ) throws -> (envelope: SyncEnvelope, checkpoint: SyncCheckpoint) {
        guard RecordDomains.sealingDomains.contains(domain) else { throw MindSyncError.invalidKeyDomain }
        if let previous {
            // This device's own position, one a next envelope can follow.
            guard previous.authorDeviceID == identity.deviceID,
                  previous.deviceSeq >= 1, previous.deviceSeq < UInt64.max,
                  previous.envelopeHash.count == SyncCheckpoint.genesisHash.count
            else { throw MindSyncError.invalidCheckpoint }
        }
        let header = EnvelopeHeader(
            authorDeviceID: identity.deviceID,
            deviceSeq: (previous?.deviceSeq ?? 0) + 1,
            prevEnvelopeHash: previous?.envelopeHash ?? SyncCheckpoint.genesisHash,
            keyEpoch: epoch.number
        )
        let ciphertext = try EnvelopeSealer.seal(try record.encoded(), header: header, accountID: accountID, using: epoch.key(for: domain), domain: domain)
        let unsigned = SyncEnvelope(header: header, ciphertext: ciphertext, signature: Data())
        let signature = try identity.signingKey.signature(for: unsigned.signedContent(accountID: accountID))
        let envelope = SyncEnvelope(header: header, ciphertext: ciphertext, signature: signature)
        let checkpoint = SyncCheckpoint(authorDeviceID: identity.deviceID, deviceSeq: header.deviceSeq, envelopeHash: envelope.hash(accountID: accountID))
        return (envelope, checkpoint)
    }
}
