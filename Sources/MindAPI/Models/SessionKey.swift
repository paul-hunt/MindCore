// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// This device's ID and everyday hybrid signing key, for proving a session
/// (SECURITY_DESIGN.md §12.3). The everyday key is the one background sync
/// already uses, so a proof never asks the person for anything; the
/// membership key is never used for it.
public struct SessionKey: Sendable {
    public let deviceID: UUID
    public let signingKey: HybridSigningKey

    public init(deviceID: UUID, signingKey: HybridSigningKey) {
        self.deviceID = deviceID
        self.signingKey = signingKey
    }
}

/// Gives `MindAPIClient` this device's `SessionKey` for an account when the
/// server asks for a proof, or nil if the device has no identity yet.
public typealias SessionKeyProvider = @Sendable (_ accountID: UUID) throws -> SessionKey?
