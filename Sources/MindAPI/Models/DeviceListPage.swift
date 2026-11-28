// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindSync

/// `GET /v1/devices/list`: entries after a position, and the server's head.
/// Verify them with `VerifiedDeviceList` before trusting anything.
public struct DeviceListPage: Sendable, Hashable, Decodable {
    public let entries: [DeviceListEntry]
    public let head: DeviceListHead?
}
