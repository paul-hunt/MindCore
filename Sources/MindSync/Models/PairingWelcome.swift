// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// The trusted device's answer once the user approved: the device-list head
/// that includes the new device, and the current epoch wrapped to it
/// (SECURITY_DESIGN.md §5.3).
public struct PairingWelcome: Sendable, Hashable, Codable {
    public let accountID: UUID
    public let head: DeviceListHead
    public let keyEnvelope: KeyEnvelope

    public init(accountID: UUID, head: DeviceListHead, keyEnvelope: KeyEnvelope) {
        self.accountID = accountID
        self.head = head
        self.keyEnvelope = keyEnvelope
    }
}
