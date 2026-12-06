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

    private enum CodingKeys: String, CodingKey {
        case envelopes, cursor, hasMore, compactedThrough, keysRetiredBelow
    }

    /// Server sequence numbers above `AcceptedEnvelope.maximumServerSeq`
    /// make the page invalid, so no device stores one it can't hold.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        envelopes = try container.decode([SyncEnvelope].self, forKey: .envelopes)
        cursor = try container.decode(UInt64.self, forKey: .cursor)
        hasMore = try container.decode(Bool.self, forKey: .hasMore)
        compactedThrough = try container.decodeIfPresent(UInt64.self, forKey: .compactedThrough)
        keysRetiredBelow = try container.decodeIfPresent(UInt32.self, forKey: .keysRetiredBelow)
        let limit = AcceptedEnvelope.maximumServerSeq
        guard cursor <= limit, (compactedThrough ?? 0) <= limit, envelopes.allSatisfy({ ($0.serverSeq ?? 0) <= limit }) else {
            throw DecodingError.dataCorruptedError(forKey: .cursor, in: container, debugDescription: "serverSeq out of range")
        }
    }
}
