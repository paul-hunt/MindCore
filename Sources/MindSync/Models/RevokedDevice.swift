// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device the verified device list no longer trusts. Its envelopes after
/// `lastAcceptedDeviceSeq` are rejected (SECURITY_DESIGN.md §4.6, §7.4).
public struct RevokedDevice: Sendable, Hashable {
    public let keys: DevicePublicKeys
    public let revokedAtSeq: UInt64
    public let lastAcceptedDeviceSeq: UInt64
}
