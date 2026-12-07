// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindSync

/// `GET /v1/devices/list`: entries after a position, and the server's head.
/// Verify them with `VerifiedDeviceList` before trusting anything.
public struct DeviceListPage: Sendable, Hashable, Decodable {
    public let entries: [DeviceListEntry]
    public let head: DeviceListHead?
    /// More entries follow this page: the server sends a long list a page at
    /// a time. `MindAPIClient.deviceList(after:)` reads every page, so what
    /// it returns never has more.
    public let hasMore: Bool

    init(entries: [DeviceListEntry], head: DeviceListHead?, hasMore: Bool = false) {
        self.entries = entries
        self.head = head
        self.hasMore = hasMore
    }

    private enum CodingKeys: String, CodingKey {
        case entries, head, hasMore
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        entries = try container.decode([DeviceListEntry].self, forKey: .entries)
        head = try container.decodeIfPresent(DeviceListHead.self, forKey: .head)
        hasMore = try container.decodeIfPresent(Bool.self, forKey: .hasMore) ?? false
    }
}
