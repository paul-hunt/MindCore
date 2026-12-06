// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// How often, and how patiently, calls that are safe to repeat are retried
/// after a network failure, a 5xx or a 429.
public struct RetryPolicy: Sendable {
    /// Attempts in all, including the first.
    public var maxAttempts: Int
    /// Seconds before the first retry; doubled each time, with jitter.
    public var baseDelay: TimeInterval
    public var maxDelay: TimeInterval
    var sleep: @Sendable (TimeInterval) async throws -> Void

    public static let standard = RetryPolicy(maxAttempts: 3, baseDelay: 0.5, maxDelay: 8)

    public init(
        maxAttempts: Int,
        baseDelay: TimeInterval,
        maxDelay: TimeInterval,
        sleep: @escaping @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(for: .seconds($0)) }
    ) {
        self.maxAttempts = maxAttempts
        self.baseDelay = baseDelay
        self.maxDelay = maxDelay
        self.sleep = sleep
    }

    /// The wait after attempt `attempt` (1-based) failed. A server's
    /// `Retry-After` is honoured up to `maxDelay`.
    func delay(after attempt: Int, retryAfter: TimeInterval?) -> TimeInterval {
        if let retryAfter, retryAfter.isFinite {
            return min(max(retryAfter, 0), maxDelay)
        }
        let ceiling = min(maxDelay, baseDelay * pow(2, Double(attempt - 1)))
        // Half fixed, half random, so devices that failed together don't retry together.
        return ceiling / 2 + Double.random(in: 0...(ceiling / 2))
    }
}
