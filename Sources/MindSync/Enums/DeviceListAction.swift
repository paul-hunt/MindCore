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
}
