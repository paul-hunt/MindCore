// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Why a device list was rejected (SECURITY_DESIGN.md §4.3). Every case except
/// `empty` is a security alert: show it, never auto-resolve it.
public enum DeviceListError: Error, Sendable, Equatable {
    /// No entries at all.
    case empty
    /// An entry's sequence number isn't the next one.
    case sequenceGap(expected: UInt64, found: UInt64)
    /// An entry doesn't link to the hash of the one before.
    case brokenLink(seq: UInt64)
    /// An entry's signature doesn't verify.
    case badSignature(seq: UInt64)
    /// An entry that introduces a recovery key (`genesis`, `rotateRecovery`)
    /// has no signature by that key (SECURITY_DESIGN.md §4.4).
    case missingRecoveryProof(seq: UInt64)
    /// Its signature by the recovery key it introduces doesn't verify.
    case badRecoveryProof(seq: UInt64)
    /// An entry is signed by a device that isn't authorized at that point.
    case unauthorizedSigner(seq: UInt64)
    /// An entry is missing fields its action needs, or breaks a rule (for
    /// example adding a device ID that was already used).
    case invalidEntry(seq: UInt64)
    /// A revocation wasn't followed by a key rotation before anything else.
    case rotationRequired(seq: UInt64)
    /// The list is shorter than the head this device has already verified.
    case rollback(pinnedSeq: UInt64, receivedSeq: UInt64)
    /// The list disagrees with the head this device has already verified.
    case fork(seq: UInt64)

    public var isSecurityAlert: Bool {
        self != .empty
    }
}
