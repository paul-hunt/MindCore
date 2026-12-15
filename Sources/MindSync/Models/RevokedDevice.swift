// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device the verified device list no longer trusts. Its envelopes after
/// `lastAcceptedDeviceSeq` are rejected, and the one there must have
/// `lastAcceptedEnvelopeHash` (SECURITY_DESIGN.md §4.6, §7.4).
public struct RevokedDevice: Sendable, Hashable {
    public let keys: DevicePublicKeys
    /// The entry that added it, kept from its `AuthorizedDevice`.
    public let addedAtSeq: UInt64
    public let revokedAtSeq: UInt64
    public let lastAcceptedDeviceSeq: UInt64
    /// The hash of its envelope at `lastAcceptedDeviceSeq` (zero bytes for 0).
    public let lastAcceptedEnvelopeHash: Data

    /// Its last kept position, as a checkpoint.
    public var cutoff: SyncCheckpoint {
        SyncCheckpoint(authorDeviceID: keys.deviceID, deviceSeq: lastAcceptedDeviceSeq, envelopeHash: lastAcceptedEnvelopeHash)
    }
}
