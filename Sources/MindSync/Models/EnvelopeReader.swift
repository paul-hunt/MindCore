// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Reads incoming sync envelopes (SECURITY_DESIGN.md §7.2), in this order: the author
/// is in this device's own verified device list (or was, up to its revocation
/// cutoff); the signature is the author's; the envelope continues the author's
/// hash chain; the epoch is in the list and this device's key for it matches
/// the list's commitment. Only then is anything decrypted, trying each record
/// key in turn (`RecordDomains`); then the record must belong under the key
/// that opened it, name a device-list head no older than its author's
/// addition, and not be under an epoch its author knew was superseded. The
/// account is always the list's.
///
/// A revoked author's envelopes are read only up to the revocation's
/// cutoff, which names both a position and that envelope's hash
/// (SECURITY_DESIGN.md §7.4): before it they're `.held`, at it only the
/// named envelope is a `.record`, and past it they're rejected.
public enum EnvelopeReader {
    /// - Parameters:
    ///   - list: this device's verified device list, whose account the
    ///     envelope must belong to (external review MC-024).
    ///   - checkpoint: the author's last verified position, if any.
    ///   - domains: which record types belong under which key, to refuse a
    ///     record opened under a key that isn't its own.
    ///   - epoch: this device's keys for an epoch number, if it has them.
    public static func read(
        _ envelope: SyncEnvelope,
        list: VerifiedDeviceList,
        checkpoint: SyncCheckpoint?,
        domains: RecordDomains = RecordDomains(),
        epoch: (UInt32) -> KeyEpoch?
    ) -> EnvelopeReading {
        let header = envelope.header
        let accountID = list.accountID
        // Chains start at 1; position 0 would sit under every cutoff.
        guard header.deviceSeq >= 1 else { return .rejected(.invalidPosition) }
        let signingKey: Data
        let cutoff: SyncCheckpoint?
        let addedAtSeq: UInt64
        if let device = list.devices[header.authorDeviceID] {
            signingKey = device.keys.signingKey
            cutoff = nil
            addedAtSeq = device.addedAtSeq
        } else if let revoked = list.revoked[header.authorDeviceID] {
            guard header.deviceSeq <= revoked.lastAcceptedDeviceSeq else { return .rejected(.afterRevocation) }
            signingKey = revoked.keys.signingKey
            cutoff = revoked.cutoff
            addedAtSeq = revoked.addedAtSeq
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
        // At a revoked author's cutoff, only the envelope the revocation
        // names (SECURITY_DESIGN.md §7.4): its signature alone proves
        // nothing, as the removed device can still sign.
        if let cutoff, header.deviceSeq == cutoff.deviceSeq, hash != cutoff.envelopeHash {
            return .rejected(.notTheCutoffEnvelope)
        }

        guard let keys = epoch(header.keyEpoch), keys.number == header.keyEpoch, list.confirms(keys)
        else { return .rejected(.unknownEpoch(header.keyEpoch)) }

        // The domain isn't in the header for the server to change: only the
        // right key (and domain label) passes AES-GCM authentication. The
        // others fail before anything is decrypted.
        guard let (plaintext, domain) = open(envelope.ciphertext, header: header, accountID: accountID, keys: keys),
              let record = try? SyncRecord.decode(plaintext)
        else { return .rejected(.unreadable) }
        guard domains.accepts(record.recordType, openedUnder: domain) else { return .rejected(.wrongKeyDomain) }
        // Its author can't have seen a list without itself in it: an older
        // head would let it write under an epoch from before it joined
        // (external review MC-018).
        guard record.deviceListHead.seq >= addedAtSeq else { return .rejected(.beforeAuthorAdded) }
        if list.isStale(header.keyEpoch, seenHead: record.deviceListHead) {
            return .rejected(.staleEpoch)
        }
        if !list.contains(record.deviceListHead) {
            // A head ahead of ours means our list is behind; one at a known
            // position with another hash is a forged or forked claim.
            return record.deviceListHead.seq > list.head.seq ? .needsNewerDeviceList : .rejected(.unreadable)
        }
        let checkpoint = SyncCheckpoint(authorDeviceID: header.authorDeviceID, deviceSeq: header.deviceSeq, envelopeHash: hash)
        // Before a revoked author's cutoff, a chain the removed device made
        // after its removal looks the same as the real one until it reaches
        // the cutoff's hash: hold it until then.
        if let cutoff, header.deviceSeq < cutoff.deviceSeq {
            return .held(record, checkpoint: checkpoint)
        }
        return .record(record, checkpoint: checkpoint)
    }

    /// The plaintext and the domain whose key opened it, trying
    /// `RecordDomains.sealingDomains` in order; `nil` if none does.
    static func open(_ ciphertext: Data, header: EnvelopeHeader, accountID: UUID, keys: KeyEpoch) -> (Data, KeyDomain)? {
        for domain in RecordDomains.sealingDomains {
            if let plaintext = try? EnvelopeSealer.open(ciphertext, header: header, accountID: accountID, using: keys.key(for: domain), domain: domain) {
                return (plaintext, domain)
            }
        }
        return nil
    }
}
