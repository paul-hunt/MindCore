// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Which end of a device-to-device transfer this is.
public enum TransferRole: Sendable {
    /// The old device: shows the code, sends the journal.
    case sender
    /// The new device: scans the code, receives the journal.
    case receiver
}
