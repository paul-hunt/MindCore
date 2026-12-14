// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Writes sync envelopes (SECURITY_DESIGN.md §7.1): pads and encrypts the record under
/// one of the epoch's record keys (journal records unless `RecordDomains`
/// says otherwise) with the header bound in, then signs header and
/// ciphertext with the device's signing key (encrypt-then-sign), chained to
/// the device's previous envelope.
public enum EnvelopeAuthor {
    /// - Parameters:
    ///   - previous: this device's last envelope (its own chain position),
    ///     or `nil` for its first.
    ///   - domain: one of `RecordDomains.sealingDomains`; anything but
    ///     `journalRecords` only once every device opens it
    ///     (`RecordDomains.allOpen`).
    /// - Returns: the envelope and this device's new chain position.
    public static func seal(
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
