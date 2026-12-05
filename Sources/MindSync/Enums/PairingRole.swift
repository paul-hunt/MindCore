// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Which side of a pairing a device is on (SECURITY_DESIGN.md §5). Either side may
/// show the QR code; whichever has a usable camera scans.
///
/// Raw values are part of the QR format; never renumber one.
public enum PairingRole: UInt8, Sendable, Codable {
    /// Signed in, but not yet in the device list.
    case newDevice = 1
    /// Already authorized; approves the new device.
    case trustedDevice = 2
}
