// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// The result of reading an incoming envelope (SECURITY_DESIGN.md §7.2).
public enum EnvelopeReading: Sendable, Equatable {
    /// Verified and decrypted; `checkpoint` is the author's new position.
    case record(SyncRecord, checkpoint: SyncCheckpoint)
    /// Verified and decrypted, but from a revoked author before its cutoff
    /// (SECURITY_DESIGN.md §7.4): continue its chain from `checkpoint`, but
    /// apply nothing from it until an envelope reads as `.record` at the
    /// cutoff, which proves the chain is the one the revocation kept. If it
    /// never does, drop what was held.
    case held(SyncRecord, checkpoint: SyncCheckpoint)
    /// Already seen; ignore.
    case replay
    /// Earlier envelopes from this author are missing.
    case gap(expected: UInt64)
    /// Conflicting history for this author: a security alert.
    case fork
    /// The author saw a newer device list than this device has: refresh the
    /// list and read again.
    case needsNewerDeviceList
    case rejected(EnvelopeRejection)
}
