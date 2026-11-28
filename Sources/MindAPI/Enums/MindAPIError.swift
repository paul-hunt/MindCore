// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Errors raised by MindAPI.
public enum MindAPIError: Error, Sendable, Equatable {
    /// The base URL is not HTTPS or its host is not on the allowlist.
    case disallowedHost
    /// This device isn't signed in to the sync service.
    case notSignedIn
    /// The server ended this device's session: its refresh token was refused
    /// (expired, revoked, or reused) or the device was removed. The stored
    /// session has been deleted; sign in again.
    case sessionEnded(reason: String)
    /// The device has no network connection.
    case offline
    /// The service couldn't be reached, even after retrying.
    case network
    /// The call needs an active subscription (HTTP 402).
    case subscriptionRequired
    /// The server refused the call. `code` is its `{"error": code}`.
    case server(status: Int, code: String)
    /// The response wasn't what this endpoint returns.
    case invalidResponse
}
