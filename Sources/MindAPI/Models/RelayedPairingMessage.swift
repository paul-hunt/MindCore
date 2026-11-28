// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// A message from the other device, as the relay passed it on. `message` is
/// `PairingChannel` ciphertext; `index` is the cursor for the next poll.
public struct RelayedPairingMessage: Sendable, Hashable, Decodable {
    public let index: Int
    public let message: Data
}
