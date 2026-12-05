// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The server's answer to a claim on a job (`POST /v1/jobs/claim`).
public enum JobClaim: Sendable, Hashable, Decodable {
    /// This device has the job until the lease expires.
    case granted(JobLease)
    /// Another device holds a lease on it until then.
    case held(until: Date)
    /// A device finished it with this token; its result comes by sync.
    case completed(fencingToken: UInt64, at: Date)

    private enum CodingKeys: String, CodingKey {
        case lease, heldUntil, completed
    }

    private struct Completion: Decodable {
        let fencingToken: UInt64
        let completedAt: Date
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let lease = try container.decodeIfPresent(JobLease.self, forKey: .lease) {
            self = .granted(lease)
        } else if let until = try container.decodeIfPresent(Date.self, forKey: .heldUntil) {
            self = .held(until: until)
        } else if let completion = try container.decodeIfPresent(Completion.self, forKey: .completed) {
            self = .completed(fencingToken: completion.fencingToken, at: completion.completedAt)
        } else {
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Not a job claim"))
        }
    }
}
