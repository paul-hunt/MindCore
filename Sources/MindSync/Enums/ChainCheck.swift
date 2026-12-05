// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// The result of checking an envelope against its author's hash chain (SECURITY_DESIGN.md §7.3).
public enum ChainCheck: Sendable, Equatable {
    /// Next in sequence and links to the last verified envelope.
    case accept
    /// Already seen; ignore.
    case replay
    /// Earlier envelopes are missing; refetch, and alert if the gap persists.
    case gap(expected: UInt64)
    /// Conflicting history for this author; raise a security alert, never auto-resolve.
    case fork
}
