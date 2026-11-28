// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// A pairing relay request on the server (PROJECT.md §5.5): its ID goes in
/// the QR code, and it closes at `expiresAt`.
public struct PairingTicket: Sendable, Hashable, Decodable {
    public let requestID: UUID
    public let expiresAt: Date
}
