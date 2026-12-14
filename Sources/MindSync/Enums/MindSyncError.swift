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
}
