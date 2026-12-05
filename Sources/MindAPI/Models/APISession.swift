// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// This device's signed-in session with the sync service (SECURITY_DESIGN.md §12.3).
///
/// The tokens grant access to ciphertext only; they never make a device
/// trusted. Stored by an `APICredentialStore` (the app keeps it in the
/// keychain, this device only).
public struct APISession: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let accessToken: String
    /// When the access token stops working, by this device's clock.
    public let accessTokenExpiresAt: Date
    public let refreshToken: String

    public init(accountID: UUID, accessToken: String, accessTokenExpiresAt: Date, refreshToken: String) {
        self.accountID = accountID
        self.accessToken = accessToken
        self.accessTokenExpiresAt = accessTokenExpiresAt
        self.refreshToken = refreshToken
    }
}
