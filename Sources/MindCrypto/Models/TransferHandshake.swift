// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The start of one connection in a device-to-device transfer
/// (SECURITY_DESIGN.md §10.2).
///
/// Each end makes one for each connection, with 32 fresh random bytes (its
/// greeting), and the two ends talk in two steps before anything sealed:
///
/// 1. Each sends its `commitment`, a hash of its greeting, and reads the
///    other's.
/// 2. Only then does each send its greeting (`greeting(afterPeerCommitment:)`)
///    and read the other's, which must match the commitment it sent.
///
/// Both greetings go into the channel's keys, so every connection under a
/// code has its own keys. They also go into the channel's
/// `confirmationCode`, the six digits both screens show. Because each end
/// is bound to its greeting before it sees the other's, someone who holds
/// the code and sits between the two devices can't choose greetings that
/// make the two screens agree: they match by chance one time in a million.
///
/// Non-copyable, and consumed by `channel(peerGreeting:now:)`, so a
/// greeting serves one connection only.
public struct TransferHandshake: ~Copyable, Sendable {
    public static let greetingSize = 32
    public static let commitmentSize = 32

    let code: TransferCode
    let role: TransferRole
    let ownGreeting: Data
    /// This end's commitment to its greeting. Send it first, as it is.
    public let commitment: Data
    private var peerCommitment: Data?

    public init(code: TransferCode, role: TransferRole) {
        self.init(code: code, role: role, greeting: SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) })
    }

    init(code: TransferCode, role: TransferRole, greeting: Data) {
        self.code = code
        self.role = role
        self.ownGreeting = greeting
        self.commitment = Self.commitment(to: greeting, code: code, role: role)
    }

    /// This end's greeting, to send once the other end's commitment has
    /// arrived, and not before. Throws `transferRejected` for a commitment
    /// that isn't 32 bytes, is this end's own sent back, or comes a second
    /// time.
    public mutating func greeting(afterPeerCommitment commitment: Data) throws(MindCryptoError) -> Data {
        guard commitment.count == Self.commitmentSize, commitment != self.commitment, peerCommitment == nil else {
            throw .transferRejected
        }
        peerCommitment = Data(commitment)
        return ownGreeting
    }

    /// The channel for this connection, from the other end's greeting.
    /// Throws `transferCodeExpired` once the code is more than 5 minutes
    /// old, and `transferRejected` before `greeting(afterPeerCommitment:)`,
    /// or for a greeting that isn't 32 bytes, is this end's own sent back,
    /// or doesn't match the commitment the other end sent.
    public consuming func channel(peerGreeting: Data, now: Date = .now) throws(MindCryptoError) -> TransferChannel {
        guard !code.isExpired(at: now) else { throw .transferCodeExpired }
        let peerRole: TransferRole = role == .sender ? .receiver : .sender
        guard let peerCommitment, peerGreeting.count == Self.greetingSize, peerGreeting != ownGreeting,
              Self.commitment(to: Data(peerGreeting), code: code, role: peerRole) == peerCommitment
        else { throw .transferRejected }
        let senderGreeting = role == .sender ? ownGreeting : Data(peerGreeting)
        let receiverGreeting = role == .sender ? Data(peerGreeting) : ownGreeting
        return TransferChannel(code: code, role: role, senderGreeting: senderGreeting, receiverGreeting: receiverGreeting)
    }

    /// SHA-256("milliMind transfer commitment v1" ‖ id ‖ role ‖ greeting),
    /// with role 1 for the sender and 2 for the receiver.
    static func commitment(to greeting: Data, code: TransferCode, role: TransferRole) -> Data {
        var data = Data("milliMind transfer commitment v1".utf8) + Data(code.id.utf8)
        data.append(role == .sender ? 0x01 : 0x02)
        data += greeting
        return Data(SHA256.hash(data: data))
    }
}
