// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The subscription state the server holds for this account (SECURITY_DESIGN.md §13).
public struct EntitlementStatus: Sendable, Hashable, Decodable {
    public let active: Bool
    public let expiresAt: Date?
}
