// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Why typed-in words aren't a recovery secret.
public enum RecoverySecretError: Error, Sendable, Equatable {
    /// Not 24 words.
    case wrongWordCount(Int)
    /// The word at this position (1-based) isn't in the word list.
    case unknownWord(position: Int)
    /// Every word is real, but the last word's checksum doesn't match: most
    /// likely one word was copied wrong or two were swapped.
    case checksumMismatch
}
