// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// A pairing relay request on the server (SECURITY_DESIGN.md §5.3): its ID goes in
/// the QR code, and it closes at `expiresAt`.
public struct PairingTicket: Sendable, Hashable, Decodable {
    public let requestID: UUID
    public let expiresAt: Date
}
