// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// The new device introducing itself over the pairing channel. The trusted
/// device shows its name and model and asks the user to confirm (§5.5 step 4).
public struct PairingHello: Sendable, Hashable, Codable {
    public let device: DevicePublicKeys
    public let details: DeviceDetails

    public init(device: DevicePublicKeys, details: DeviceDetails) {
        self.device = device
        self.details = details
    }
}
