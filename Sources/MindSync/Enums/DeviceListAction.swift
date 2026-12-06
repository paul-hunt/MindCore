// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Actions recorded in the signed device list (SECURITY_DESIGN.md §4.1).
///
/// Raw values are part of the signed wire format; never rename or reuse one.
public enum DeviceListAction: String, Sendable, Codable, CaseIterable {
    case genesis
    case addDevice
    case revokeDevice
    case rotateEpoch
    case rotateRecovery

    /// Whether the entry changes who can get into the journal: a device
    /// signs it with its membership key, which needs the device owner
    /// (SECURITY_DESIGN.md §4.3). Genesis is the first device's own; a key
    /// rotation keeps the same devices and runs in background sync.
    public var changesMembership: Bool {
        switch self {
        case .addDevice, .revokeDevice, .rotateRecovery: true
        case .genesis, .rotateEpoch: false
        }
    }
}
