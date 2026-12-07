// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The body of `/v1/auth/apple/exchange` and `/v1/auth/device-proof` (with
/// `accountID`) and `/v1/auth/refresh`.
struct TokenResponse: Decodable {
    let accountID: UUID?
    let accessToken: String
    let accessTokenExpiresAt: Date
    let refreshToken: String
    /// The Apple exchange's answer for a device the list removed: the
    /// session can only read the list (SECURITY_DESIGN.md §12.3).
    let deviceRevoked: Bool?
}
