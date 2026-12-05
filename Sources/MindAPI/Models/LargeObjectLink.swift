// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindSync

/// Which large object an envelope in a push points to (SECURITY_DESIGN.md §7.7).
struct LargeObjectLink: Encodable {
    let envelopeID: UUID
    let objectID: UUID
}

/// A push carrying large-object links.
struct PushBody: Encodable {
    let envelopes: [SyncEnvelope]
    let largeObjects: [LargeObjectLink]
}

/// One chunk upload.
struct LargeObjectChunkUpload: Encodable {
    let chunkCount: Int
    let chunk: Data
}
