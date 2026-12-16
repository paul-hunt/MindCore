// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// The device showing the pairing QR code. It accepts exactly one scanner:
/// the secret is single-use, so a second first message is refused even if it
/// is valid (SECURITY_DESIGN.md §5).
///
/// Non-copyable: `isUsed` is what makes the secret single-use, so a copy
/// taken before `accept` could accept a second scanner and open a second
/// channel with the same keys.
public struct PairingHost: ~Copyable, Sendable {
    public let invitation: PairingInvitation
    private let keyAgreementKey: DeviceKeyAgreementKey
    public private(set) var isUsed = false

    /// Makes a fresh code for `identity` to show.
    public init(identity: DeviceIdentity, role: PairingRole, requestID: UUID = UUID(), now: Date = .now) {
        self.invitation = .create(requestID: requestID, displayerRole: role, displayer: identity.publicKeys, now: now)
        self.keyAgreementKey = identity.keyAgreementKey
    }

    /// Opens the scanner's first message and the channel for the rest.
    public mutating func accept(_ sealed: Data, now: Date = .now) throws(PairingError) -> PairingOpening {
        guard !isUsed else { throw .alreadyUsed }
        let opening = try PairingChannel.accept(sealed, for: invitation, keyAgreementKey: keyAgreementKey, now: now)
        isUsed = true
        return opening
    }
}
