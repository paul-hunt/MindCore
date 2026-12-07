// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// What a signed server challenge is for (SECURITY_DESIGN.md §12.3). The
/// purpose is part of what's signed, so a proof for one can't be used for
/// the other.
public enum ChallengePurpose: String, Sendable, Codable {
    /// Proving the session's device holds its listed everyday key.
    case deviceSession = "device-session"
    /// The recovery key approving the account's deletion.
    case deleteAccount = "delete-account"
}
