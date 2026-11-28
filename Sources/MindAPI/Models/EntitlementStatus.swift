// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The subscription state the server holds for this account (PROJECT.md §11).
public struct EntitlementStatus: Sendable, Hashable, Decodable {
    public let active: Bool
    public let expiresAt: Date?
}
