// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device the verified device list currently trusts.
public struct AuthorizedDevice: Sendable, Hashable {
    public let keys: DevicePublicKeys
    /// The entry that added it (1 for the genesis device).
    public let addedAtSeq: UInt64
    /// Its encrypted name and model (`DeviceDetails`), if any.
    public let encryptedDetails: Data?
}
