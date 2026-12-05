// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Writes sync envelopes (SECURITY_DESIGN.md §7.1): pads and encrypts the record under
/// the epoch's journal-records key with the header bound in, then signs header
/// and ciphertext with the device's signing key (encrypt-then-sign), chained to
/// the device's previous envelope.
public enum EnvelopeAuthor {
    /// - Parameter previous: this device's last envelope (its own chain
    ///   position), or `nil` for its first.
    /// - Returns: the envelope and this device's new chain position.
    public static func seal(
        _ record: SyncRecord,
        accountID: UUID,
        identity: DeviceIdentity,
        epoch: KeyEpoch,
        after previous: SyncCheckpoint?
    ) throws -> (envelope: SyncEnvelope, checkpoint: SyncCheckpoint) {
        let header = EnvelopeHeader(
            authorDeviceID: identity.deviceID,
            deviceSeq: (previous?.deviceSeq ?? 0) + 1,
            prevEnvelopeHash: previous?.envelopeHash ?? SyncCheckpoint.genesisHash,
            keyEpoch: epoch.number
        )
        let ciphertext = try EnvelopeSealer.seal(try record.encoded(), header: header, accountID: accountID, using: epoch.key(for: .journalRecords))
        let unsigned = SyncEnvelope(header: header, ciphertext: ciphertext, signature: Data())
        let signature = try identity.signingKey.signature(for: unsigned.signedContent(accountID: accountID))
        let envelope = SyncEnvelope(header: header, ciphertext: ciphertext, signature: signature)
        let checkpoint = SyncCheckpoint(authorDeviceID: identity.deviceID, deviceSeq: header.deviceSeq, envelopeHash: envelope.hash(accountID: accountID))
        return (envelope, checkpoint)
    }
}
