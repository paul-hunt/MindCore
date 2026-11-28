// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The body of `/v1/auth/apple/exchange` (with `accountID`) and `/v1/auth/refresh`.
struct TokenResponse: Decodable {
    let accountID: UUID?
    let accessToken: String
    let accessTokenExpiresAt: Date
    let refreshToken: String
}
