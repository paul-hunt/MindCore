// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The account's sync storage (`GET /v1/sync/usage`; SECURITY_DESIGN.md §12.5):
/// what its envelopes use, its quota, and what a compaction would free now
/// (envelopes under epochs before the current one). Counts only: the server
/// can't tell what any envelope holds.
public struct StorageUsage: Sendable, Hashable, Codable {
    public struct Amount: Sendable, Hashable, Codable {
        public let envelopes: Int
        /// Ciphertext bytes.
        public let bytes: Int

        public init(envelopes: Int, bytes: Int) {
            self.envelopes = envelopes
            self.bytes = bytes
        }
    }

    public let usage: Amount
    public let quota: Amount
    public let reclaimable: Amount

    public init(usage: Amount, quota: Amount, reclaimable: Amount) {
        self.usage = usage
        self.quota = quota
        self.reclaimable = reclaimable
    }

    /// The fuller of envelopes and bytes, 0...1 (more once over).
    public var fractionUsed: Double {
        let envelopes = quota.envelopes > 0 ? Double(usage.envelopes) / Double(quota.envelopes) : 0
        let bytes = quota.bytes > 0 ? Double(usage.bytes) / Double(quota.bytes) : 0
        return max(envelopes, bytes)
    }
}
