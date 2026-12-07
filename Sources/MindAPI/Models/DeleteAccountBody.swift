// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The body of `DELETE /v1/account`, when there is one.
struct DeleteAccountBody: Encodable {
    /// A fresh Sign in with Apple authorization code, so the service can
    /// revoke milliMind's authorization too.
    let appleAuthorizationCode: String?
    /// A `delete-account` challenge the recovery key signed, for a device
    /// that isn't in the list (SECURITY_DESIGN.md §12.3).
    let recoveryProof: ChallengeProof?
}
