// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device the verified device list no longer trusts. Its envelopes after
/// `lastAcceptedDeviceSeq` are rejected (PROJECT.md §5.4, §6.3).
public struct RevokedDevice: Sendable, Hashable {
    public let keys: DevicePublicKeys
    public let revokedAtSeq: UInt64
    public let lastAcceptedDeviceSeq: UInt64
}
