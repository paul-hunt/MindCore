// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// Compares other devices' signed checkpoints (`CheckpointRecord`) with this
/// device's own verified positions (SECURITY_DESIGN.md §8.2).
///
/// A finding is evidence, not a guess, but of a disagreement rather than of
/// who caused it. A checkpoint only reaches this device after everything it
/// describes was already in the log, so a withheld chain means the server
/// didn't deliver what another device verified. A contradiction means two
/// signed claims about one position disagree: the server showed devices
/// different histories, or a device signed something false (a bug, or a
/// device someone else controls). Either way sync should stop and say so,
/// without blaming one party as fact.
public enum CheckpointAudit {
    /// Whether a trusted device verified a different envelope at a position
    /// this device verified too: a fork.
    ///
    /// - Parameter verified: this device's position for the same author.
    public static func contradicts(_ claim: SyncCheckpoint, verified: SyncCheckpoint?) -> Bool {
        guard let verified, verified.authorDeviceID == claim.authorDeviceID, verified.deviceSeq == claim.deviceSeq else { return false }
        return verified.envelopeHash != claim.envelopeHash
    }

    /// Authors other devices have verified further than this device has,
    /// though this device has read the whole log after their checkpoints:
    /// the server is holding the rest of those chains back from this device.
    ///
    /// Call it only after a pull that reached the end of the log without a
    /// problem. A revoked author's chain counts only up to its cutoff; an
    /// author the verified list has never held is ignored, as this device
    /// accepts nothing from it.
    ///
    /// - Parameters:
    ///   - claims: positions from verified checkpoints, any number per author.
    ///   - positions: this device's verified position per author.
    ///   - list: this device's verified device list.
    ///   - selfID: this device; its own chain is checked by `wasWithheld`.
    /// - Returns: the authors, ordered by ID.
    public static func withheldAuthors(claims: [SyncCheckpoint], positions: [UUID: SyncCheckpoint], list: VerifiedDeviceList, selfID: UUID) -> [UUID] {
        var furthest: [UUID: UInt64] = [:]
        for claim in claims where claim.authorDeviceID != selfID {
            var seq = claim.deviceSeq
            if let revoked = list.revoked[claim.authorDeviceID] {
                seq = min(seq, revoked.lastAcceptedDeviceSeq)
            } else if list.devices[claim.authorDeviceID] == nil {
                continue
            }
            furthest[claim.authorDeviceID] = max(furthest[claim.authorDeviceID] ?? 0, seq)
        }
        return furthest
            .filter { $0.value > (positions[$0.key]?.deviceSeq ?? 0) }
            .map(\.key)
            .sorted { $0.uuidString < $1.uuidString }
    }

    /// Whether the server kept this device's envelopes from a device whose
    /// checkpoint reached `throughServerSeq` but this device's chain only to
    /// `claimedSeq`.
    ///
    /// - Parameter nextServerSeq: the `serverSeq` this device's push was
    ///   given for its envelope at `claimedSeq + 1`, if it knows it.
    public static func wasWithheld(claimedSeq: UInt64, throughServerSeq: UInt64, nextServerSeq: UInt64?) -> Bool {
        guard let nextServerSeq else { return false }
        return nextServerSeq <= throughServerSeq
    }
}
