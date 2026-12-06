// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// A pairing channel and its first message, as `PairingChannel.start` and
/// `PairingHost.accept` return them. Non-copyable, like the channel.
/// Frozen so callers can take the channel out of it.
@frozen
public struct PairingOpening: ~Copyable, Sendable {
    public var channel: PairingChannel
    /// On the scanning device, the sealed first message to send through
    /// the relay; on the displaying device, the first message opened.
    public let message: Data

    init(channel: consuming PairingChannel, message: Data) {
        self.channel = channel
        self.message = message
    }
}
