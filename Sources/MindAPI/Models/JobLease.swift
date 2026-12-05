// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// A lease on an inference job (SECURITY_DESIGN.md §11): while it lasts, no
/// other device is given the job. `fencingToken` comes from the account's
/// counter, so a lease granted later, for any job, always has a larger one;
/// a result carries its token, and devices keep the result with the larger.
public struct JobLease: Sendable, Hashable, Codable {
    public let leaseID: UUID
    public let fencingToken: UInt64
    /// When another device may take the job. Claiming it again first renews it.
    public let expiresAt: Date

    public init(leaseID: UUID, fencingToken: UInt64, expiresAt: Date) {
        self.leaseID = leaseID
        self.fencingToken = fencingToken
        self.expiresAt = expiresAt
    }
}
