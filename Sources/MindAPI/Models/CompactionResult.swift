// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The server's answer to a compaction (`POST /v1/sync/compaction`).
public struct CompactionResult: Sendable, Hashable, Codable {
    /// Envelopes deleted by this request (0 when sent again).
    public let deletedEnvelopes: Int
    /// No envelope under a retired epoch is left, and the server deleted
    /// those epochs' key envelopes and key history: devices may forget them.
    public let keysRetired: Bool

    public init(deletedEnvelopes: Int, keysRetired: Bool) {
        self.deletedEnvelopes = deletedEnvelopes
        self.keysRetired = keysRetired
    }
}
