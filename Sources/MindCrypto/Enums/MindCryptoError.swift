// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Errors raised by MindCrypto.
public enum MindCryptoError: Error, Sendable, Equatable {
    /// The padded plaintext is malformed (bad length prefix or non-zero padding).
    case invalidPadding
    /// The plaintext exceeds the maximum supported size.
    case plaintextTooLarge
    /// A sealed capture file is truncated or not in the expected format.
    case invalidCaptureFormat
    /// A sealed capture opened, but it belongs to a different capture ID
    /// (e.g. a file was renamed or swapped).
    case captureMismatch
    /// Bytes that should be a public key (P-256, X-Wing or ML-DSA-65, as the
    /// place requires) are not one.
    case invalidPublicKey
    /// A stored private key is truncated, of an unknown kind, or unreadable.
    case invalidStoredKey
    /// A Secure Enclave key was stored, but this device has no Secure Enclave.
    case secureEnclaveUnavailable
    /// A key envelope is malformed, or opened to a different epoch, account
    /// or device than it claims.
    case invalidKeyEnvelope
    /// A recovery envelope is malformed, or the recovery secret, account or
    /// epoch doesn't match it.
    case invalidRecoveryEnvelope
    /// The epoch was loaded without its Session key (background work), and
    /// this needs the full epoch.
    case sessionKeyUnavailable
    /// A backup file is damaged, cut short, or not a milliMind backup.
    case invalidBackup
    /// A backup from a newer version of milliMind.
    case unsupportedBackupVersion
    /// These recovery words don't open this backup.
    case wrongRecoverySecret
    /// A sealed Session space record is damaged, belongs to another record,
    /// or was sealed with a different Session space key.
    case invalidSessionRecord
    /// A transfer code (the QR code between two devices) isn't one.
    case invalidTransferCode
    /// A transfer code more than 5 minutes old.
    case transferCodeExpired
    /// A transfer message didn't open: the other device doesn't hold the
    /// code, or a message was altered, replayed or reordered.
    case transferRejected
    /// The transfer channel failed to seal a message earlier and was closed:
    /// it seals and opens nothing more.
    case transferChannelClosed
    /// This backup key is the pre-post-quantum kind (P-256): new backups need
    /// the X-Wing one from the same 24 words.
    case legacyRecoveryKey
    /// A large object's chunks don't open under its pointer: a chunk is
    /// missing, altered, reordered, from another object, epoch or account,
    /// or the pointer itself is malformed (SECURITY_DESIGN.md §7.7).
    case invalidLargeObject
}
