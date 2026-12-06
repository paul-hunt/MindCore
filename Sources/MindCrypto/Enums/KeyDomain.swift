// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Domain-separation labels for keys derived from an epoch key (SECURITY_DESIGN.md §2.3).
///
/// Each label is fixed forever once shipped. Add new cases; never rename or reuse one.
public enum KeyDomain: String, Sendable, CaseIterable {
    case journalRecords = "milliMind.v1.journal-records"
    case derivedRecords = "milliMind.v1.derived-records"
    case deviceListDetails = "milliMind.v1.device-list-details"
    case checkpoints = "milliMind.v1.checkpoints"
    case jobKeys = "milliMind.v1.job-keys"
    case keyHistory = "milliMind.v1.key-history"
    case sessionRecords = "milliMind.v1.session-records"
    case keyCommitment = "milliMind.v1.key-commitment"
    /// Keys the commitment to an epoch's Session key. Derived from the
    /// Session key, not the root key (SECURITY_DESIGN.md §2.2).
    case sessionKeyCommitment = "milliMind.v1.session-key-commitment"
    /// Locks an encrypted backup's content key for the devices holding the epoch.
    case backups = "milliMind.v1.backups"
    /// Keys for records too large for an envelope, split into chunks in R2
    /// (SECURITY_DESIGN.md §7.7); each object's key also takes a random seed
    /// carried in its signed pointer.
    case largeObjects = "milliMind.v1.large-objects"
}
