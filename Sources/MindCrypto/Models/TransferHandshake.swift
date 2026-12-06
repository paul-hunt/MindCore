// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The start of one connection in a device-to-device transfer
/// (SECURITY_DESIGN.md §10.2).
///
/// Each end makes one for each connection and sends its `greeting`, 32
/// fresh random bytes, before anything else. Both greetings go into the
/// channel's keys, so every connection under a code has its own keys: a
/// message recorded on one connection doesn't open on another, and no
/// nonce is used twice under one key. Non-copyable, and consumed by
/// `channel(peerGreeting:now:)`, so a greeting serves one connection only.
public struct TransferHandshake: ~Copyable, Sendable {
    public static let greetingSize = 32

    let code: TransferCode
    let role: TransferRole
    /// This end's random value for this connection. Send it first, as it is.
    public let greeting: Data

    public init(code: TransferCode, role: TransferRole) {
        self.init(code: code, role: role, greeting: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
    }

    init(code: TransferCode, role: TransferRole, greeting: Data) {
        self.code = code
        self.role = role
        self.greeting = greeting
    }

    /// The channel for this connection, from the other end's greeting.
    /// Throws `transferCodeExpired` once the code is more than 5 minutes
    /// old, and `transferRejected` for a greeting that isn't 32 bytes or is
    /// this end's own sent back.
    public consuming func channel(peerGreeting: Data, now: Date = .now) throws(MindCryptoError) -> TransferChannel {
        guard !code.isExpired(at: now) else { throw .transferCodeExpired }
        guard peerGreeting.count == Self.greetingSize, peerGreeting != greeting else { throw .transferRejected }
        let senderGreeting = role == .sender ? greeting : Data(peerGreeting)
        let receiverGreeting = role == .sender ? Data(peerGreeting) : greeting
        return TransferChannel(code: code, role: role, senderGreeting: senderGreeting, receiverGreeting: receiverGreeting)
    }
}
