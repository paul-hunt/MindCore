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
}
