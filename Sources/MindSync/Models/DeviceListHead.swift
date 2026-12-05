// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The latest verified position in the device list. Each device pins it and
/// rejects any list that doesn't extend it (SECURITY_DESIGN.md §4.4).
public struct DeviceListHead: Sendable, Hashable, Codable {
    public let seq: UInt64
    public let entryHash: Data

    public init(seq: UInt64, entryHash: Data) {
        self.seq = seq
        self.entryHash = entryHash
    }
}
