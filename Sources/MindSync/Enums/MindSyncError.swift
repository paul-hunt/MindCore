// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Errors raised by MindSync outside device-list verification.
public enum MindSyncError: Error, Sendable, Equatable {
    /// Encrypted device details are malformed or don't open.
    case invalidDeviceDetails
    /// Something was sealed under an epoch this device doesn't have.
    case missingEpoch(UInt32)
    /// A sync record can be sealed only under one of
    /// `RecordDomains.sealingDomains`.
    case invalidKeyDomain
    /// A device-list entry that changes membership needs the device's
    /// membership key, which is loaded only with the owner's
    /// authentication (SECURITY_DESIGN.md §4.3).
    case membershipKeyNotLoaded
    /// The chain position to write after isn't this device's, or isn't a
    /// position at all (corrupt or wrongly restored state): nothing is
    /// written rather than a chain no one would accept.
    case invalidCheckpoint
    /// This device isn't in its verified device list with these keys, so
    /// nothing it writes would be accepted.
    case notListed
    /// The list owes a key rotation, after a removal or a new recovery key
    /// (SECURITY_DESIGN.md §4.6, §6.5): finish it before writing anything.
    case rotationRequired
    /// The epoch isn't the list's current one, or doesn't match its
    /// commitments.
    case notCurrentEpoch
    /// The record doesn't name the list's head.
    case notListHead
    /// The recovery key certificate isn't signed by the list's recovery key
    /// for this account.
    case invalidRecoveryCertificate
    /// A compaction to sign again isn't the one this device vouched for, or
    /// wouldn't check out under its own signature.
    case notVouched
}
