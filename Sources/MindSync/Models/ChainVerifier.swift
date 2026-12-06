// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Checks envelopes against their author's hash chain (SECURITY_DESIGN.md §7.3).
///
/// Signature and device-list authorization checks happen separately and must
/// pass before an accepted envelope is applied.
public enum ChainVerifier {
    /// - Parameters:
    ///   - header: The incoming envelope's header.
    ///   - envelopeHash: `SyncEnvelope.hash(accountID:)` of the incoming envelope.
    ///   - checkpoint: The last verified checkpoint for this author, or `nil` if none.
    public static func check(_ header: EnvelopeHeader, envelopeHash: Data, against checkpoint: SyncCheckpoint?) -> ChainCheck {
        // Chains start at 1: an envelope or a position at 0 is never real,
        // and would let one author repeat position 0 without end, under any
        // revocation cutoff (SECURITY_DESIGN.md §7.3).
        guard header.deviceSeq >= 1, checkpoint.map({ $0.deviceSeq >= 1 }) ?? true else { return .fork }
        let lastSeq = checkpoint?.deviceSeq ?? 0
        let lastHash = checkpoint?.envelopeHash ?? SyncCheckpoint.genesisHash

        if header.deviceSeq == lastSeq {
            return envelopeHash == lastHash ? .replay : .fork
        }
        if header.deviceSeq < lastSeq {
            // Older than the checkpoint; history at that position is not retained here.
            return .replay
        }
        // `deviceSeq - 1` can't wrap (it's at least 1), and `lastSeq + 1`
        // can't overflow here (`lastSeq` is below `deviceSeq - 1`).
        if header.deviceSeq - 1 > lastSeq {
            return .gap(expected: lastSeq + 1)
        }
        return header.prevEnvelopeHash == lastHash ? .accept : .fork
    }
}
