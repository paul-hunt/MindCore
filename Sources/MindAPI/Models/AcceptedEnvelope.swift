// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// An envelope the server stored (or already had), with its `serverSeq`.
public struct AcceptedEnvelope: Sendable, Hashable, Decodable {
    public let envelopeID: UUID
    public let serverSeq: UInt64
}
