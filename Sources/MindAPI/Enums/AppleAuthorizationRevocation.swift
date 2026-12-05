// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// What happened to milliMind's Sign in with Apple authorization when the
/// sync account was deleted (`DELETE /v1/account`). The server exchanges the
/// fresh authorization code the app sends and revokes the tokens Apple
/// returns; it keeps neither.
public enum AppleAuthorizationRevocation: String, Sendable, Hashable {
    /// Apple revoked it: milliMind no longer appears under Sign in with Apple.
    case revoked
    /// No authorization code was sent (the person chose to delete without it).
    case notSent = "not_sent"
    /// The sync service can't revoke yet (no Sign in with Apple key).
    case notConfigured = "not_configured"
    /// The code was for a different Apple Account; nothing was revoked.
    case otherAppleAccount = "other_apple_account"
    /// Apple refused or couldn't be reached.
    case failed
}
