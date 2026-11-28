// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Why an incoming envelope can't be accepted (PROJECT.md §6.3). Each is a
/// security problem to surface, never something to skip quietly.
public enum EnvelopeRejection: Error, Sendable, Equatable {
    /// The author isn't in the verified device list.
    case unknownAuthor
    /// The author was revoked, and this envelope is past its last accepted one.
    case afterRevocation
    case badSignature
    /// The epoch isn't in the verified list, or this device's key for it
    /// doesn't match the list's commitment.
    case unknownEpoch(UInt32)
    /// Written under an old epoch by an author whose device list already
    /// had a newer one (§5.2): after a removal, nothing new uses old keys.
    case staleEpoch
    /// The signature is good but the ciphertext or record doesn't open.
    case unreadable
}
