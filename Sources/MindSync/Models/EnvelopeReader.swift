// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Reads incoming sync envelopes (SECURITY_DESIGN.md §7.2), in this order: the author
/// is in this device's own verified device list (or was, up to its revocation
/// cutoff); the signature is the author's; the envelope continues the author's
/// hash chain; the epoch is in the list and this device's key for it matches
/// the list's commitment. Only then is anything decrypted; then the record
/// must not be under an epoch its author knew was superseded.
public enum EnvelopeReader {
    /// - Parameters:
    ///   - list: this device's verified device list.
    ///   - checkpoint: the author's last verified position, if any.
    ///   - epoch: this device's keys for an epoch number, if it has them.
    public static func read(
        _ envelope: SyncEnvelope,
        accountID: UUID,
        list: VerifiedDeviceList,
        checkpoint: SyncCheckpoint?,
        epoch: (UInt32) -> KeyEpoch?
    ) -> EnvelopeReading {
        let header = envelope.header
        let signingKey: Data
        if let keys = list.authorizedKeys(for: header.authorDeviceID) {
            signingKey = keys.signingKey
        } else if let revoked = list.revoked[header.authorDeviceID] {
            guard header.deviceSeq <= revoked.lastAcceptedDeviceSeq else { return .rejected(.afterRevocation) }
            signingKey = revoked.keys.signingKey
        } else {
            return .rejected(.unknownAuthor)
        }

        guard SignatureVerifier.isValid(envelope.signature, for: envelope.signedContent(accountID: accountID), publicKey: signingKey) else {
            return .rejected(.badSignature)
        }

        let hash = envelope.hash(accountID: accountID)
        switch ChainVerifier.check(header, envelopeHash: hash, against: checkpoint) {
        case .accept: break
        case .replay: return .replay
        case .gap(let expected): return .gap(expected: expected)
        case .fork: return .fork
        }

        guard let commitment = list.epochCommitments[header.keyEpoch],
              let keys = epoch(header.keyEpoch), keys.number == header.keyEpoch, keys.commitment == commitment
        else { return .rejected(.unknownEpoch(header.keyEpoch)) }

        let record: SyncRecord
        do {
            let plaintext = try EnvelopeSealer.open(envelope.ciphertext, header: header, accountID: accountID, using: keys.key(for: .journalRecords))
            record = try SyncRecord.decode(plaintext)
        } catch {
            return .rejected(.unreadable)
        }
        if list.isStale(header.keyEpoch, seenHead: record.deviceListHead) {
            return .rejected(.staleEpoch)
        }
        if !list.contains(record.deviceListHead) {
            // A head ahead of ours means our list is behind; one at a known
            // position with another hash is a forged or forked claim.
            return record.deviceListHead.seq > list.head.seq ? .needsNewerDeviceList : .rejected(.unreadable)
        }
        return .record(record, checkpoint: SyncCheckpoint(authorDeviceID: header.authorDeviceID, deviceSeq: header.deviceSeq, envelopeHash: hash))
    }
}
