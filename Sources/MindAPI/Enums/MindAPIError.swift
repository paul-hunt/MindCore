// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindSync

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
    /// Signing in, the server said the list removed this device. That's its
    /// word only: `deviceList` is the account's whole list as it served it,
    /// to verify against the head this device pinned and look for a signed
    /// removal of it before acting on it (SECURITY_DESIGN.md §12.3). No
    /// session is kept.
    case deviceRevoked(accountID: UUID, deviceList: [DeviceListEntry])
    /// The call needs an active subscription (HTTP 402).
    case subscriptionRequired
    /// The service asked this device to slow down (HTTP 429). `retryAfter`
    /// is how many seconds until it may call again, when the server said.
    /// Calls of the same kind fail at once with this until then.
    case rateLimited(retryAfter: TimeInterval?)
    /// The account's sync storage is full (HTTP 507 `storage_full`): nothing
    /// new is stored until there is room. What's stored can still be read.
    case storageFull
    /// The server refused the call. `code` is its `{"error": code}`.
    case server(status: Int, code: String)
    /// The server's certificate chain is valid for the system but doesn't
    /// lead to one of the pinned certificate authorities (§12.6): something
    /// on the network, or a root installed on the device, is standing in
    /// for the sync service. Not retried; nothing was sent.
    case untrustedServerCertificate
    /// The response wasn't what this endpoint returns.
    case invalidResponse
    /// The response was longer than this call accepts
    /// (`Endpoint.maximumResponseSize`), so it was not read.
    case responseTooLarge
}
