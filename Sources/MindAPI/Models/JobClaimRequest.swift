// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The body of `POST /v1/jobs/claim`: the opaque key, how long to hold the
/// lease, and, to reopen a completed job, its last token. Nothing else about
/// the job goes to the server.
struct JobClaimRequest: Encodable, Sendable {
    let jobKey: Data
    let leaseSeconds: Int
    let reopenAfterToken: UInt64?
}
