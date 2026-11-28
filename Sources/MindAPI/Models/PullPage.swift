// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindSync

/// `GET /v1/sync/pull`: envelopes after a cursor, in `serverSeq` order.
public struct PullPage: Sendable, Hashable, Decodable {
    public let envelopes: [SyncEnvelope]
    /// Where the next page starts.
    public let cursor: UInt64
    public let hasMore: Bool
    /// The newest compaction's `throughServerSeq`: a device whose cursor is
    /// behind it starts its authors' chains from that compaction's anchors.
    public let compactedThrough: UInt64?
    /// Epochs below this have no envelopes left and their keys are gone from
    /// the server: devices may forget them too.
    public let keysRetiredBelow: UInt32?

    public init(envelopes: [SyncEnvelope], cursor: UInt64, hasMore: Bool, compactedThrough: UInt64? = nil, keysRetiredBelow: UInt32? = nil) {
        self.envelopes = envelopes
        self.cursor = cursor
        self.hasMore = hasMore
        self.compactedThrough = compactedThrough
        self.keysRetiredBelow = keysRetiredBelow
    }
}
