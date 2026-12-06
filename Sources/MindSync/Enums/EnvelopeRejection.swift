// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Why an incoming envelope can't be accepted (SECURITY_DESIGN.md §7.2). Each is a
/// security problem to surface, never something to skip quietly.
public enum EnvelopeRejection: Error, Sendable, Equatable {
    /// The author isn't in the verified device list.
    case unknownAuthor
    /// The author was revoked, and this envelope is past its last accepted one.
    case afterRevocation
    case badSignature
    /// At position 0, where no author's chain starts (chains start at 1).
    case invalidPosition
    /// The epoch isn't in the verified list, or this device's key for it
    /// doesn't match the list's commitment.
    case unknownEpoch(UInt32)
    /// Written under an old epoch by an author whose device list already
    /// had a newer one (SECURITY_DESIGN.md §7.2): after a removal, nothing new uses old keys.
    case staleEpoch
    /// The signature is good but the ciphertext or record doesn't open
    /// under any record key this device has for the epoch.
    case unreadable
    /// It opened under the derived-records or checkpoints key, but holds a
    /// kind of record this device knows belongs under another key
    /// (`RecordDomains`).
    case wrongKeyDomain
}
