// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Why pairing stopped (SECURITY_DESIGN.md §5).
public enum PairingError: Error, Sendable, Equatable {
    /// The scanned code isn't a milliMind pairing code, or is from a newer version.
    case invalidCode
    /// The code is past its expiry (at most 5 minutes).
    case expired
    /// The code was already used. Pairing secrets are single-use.
    case alreadyUsed
    /// A message didn't open with the pairing secret: it was altered, sent by
    /// someone who never saw the code, or belongs to another pairing.
    case invalidMessage
    /// A message arrived out of order or twice.
    case outOfOrder
    /// The channel failed to seal a message earlier and was closed: its
    /// message counter can't be trusted, so it seals and opens nothing more.
    case channelClosed
    /// A message wasn't the one expected at this point.
    case unexpectedMessage
    /// The device's keys don't match the ones in the code.
    case keyMismatch
    /// The welcome's device list doesn't include this device with its keys.
    case notAdded
    /// The keys received don't match the epoch committed in the device list.
    case wrongEpochKeys
}
