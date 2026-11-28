// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The latest envelope the server holds from one author device.
public struct AuthorHead: Sendable, Hashable, Decodable {
    public let authorDeviceID: UUID
    public let deviceSeq: UInt64
    public let envelopeHash: Data
}
