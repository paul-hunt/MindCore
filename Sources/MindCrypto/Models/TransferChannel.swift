// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The encryption for one connection of a device-to-device transfer
/// (SECURITY_DESIGN.md §10.2). Made by `TransferHandshake`.
///
/// Both ends derive a key for each direction from the code's secret with
/// HKDF-SHA256, salted with the code's ID and both ends' greetings for this
/// connection, and seal every message with AES-256-GCM. Each message's nonce
/// is its position in its direction, and the transfer ID and position are
/// bound in as associated data, so a message can't be replayed, dropped,
/// reordered or moved to another transfer or another connection. Nothing
/// opens without the secret: a device that didn't scan the code can't send
/// one message the other end accepts.
///
/// Both ends also derive `confirmationCode` from the same inputs, for the
/// two screens to show side by side before anything is sent.
///
/// Non-copyable: the positions are the nonces, so a copy that sealed again
/// would reuse one. A failure to seal closes the channel for good
/// (`transferChannelClosed`): it never carries on from a position that may
/// already have been used.
///
/// The positions catch a message dropped, replayed or reordered, but not
/// the last ones missing: a connection that simply ends looks the same as
/// one that was cut. Callers end a transfer with a message that says it is
/// complete (the app sends the count and SHA-256 of what it sent), and treat
/// a transfer without it as failed.
public struct TransferChannel: ~Copyable, Sendable {
    /// Six digits both ends of this connection derive, and no other
    /// connection: shown on both screens, so the person can check that the
    /// device that connected is the one in their hand (SECURITY_DESIGN.md
    /// §10.2).
    public let confirmationCode: String
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let id: Data
    var sent: UInt64 = 0
    private var received: UInt64 = 0
    private var isClosed = false

    static let salt = Data("milliMind transfer v3".utf8)

    init(code: TransferCode, role: TransferRole, senderGreeting: Data, receiverGreeting: Data) {
        let master = SymmetricKey(data: code.secret)
        let salt = Self.salt + Data(code.id.utf8) + senderGreeting + receiverGreeting
        func key(_ direction: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: master, salt: salt, info: Data(direction.utf8), outputByteCount: 32)
        }
        let toReceiver = key("sender to receiver"), toSender = key("receiver to sender")
        sendKey = role == .sender ? toReceiver : toSender
        receiveKey = role == .sender ? toSender : toReceiver
        id = Data(code.id.utf8)
        confirmationCode = Self.sixDigits(HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master, salt: salt, info: Data("milliMind transfer confirmation code v1".utf8), outputByteCount: 8
        ))
    }

    /// Six decimal digits from 8 derived bytes, as pairing's code.
    static func sixDigits(_ key: SymmetricKey) -> String {
        let value = key.withUnsafeBytes { $0.reduce(UInt64(0)) { $0 << 8 | UInt64($1) } }
        let digits = String(value % 1_000_000)
        return String(repeating: "0", count: 6 - digits.count) + digits
    }

    /// Seals the next message to the other device.
    public mutating func seal(_ message: Data) throws(MindCryptoError) -> Data {
        guard !isClosed, sent < .max else {
            isClosed = true
            throw .transferChannelClosed
        }
        let position = sent
        sent += 1
        do {
            let box = try AES.GCM.seal(message, using: sendKey, nonce: Self.nonce(position), authenticating: associated(position))
            return box.ciphertext + box.tag
        } catch {
            isClosed = true
            throw .transferChannelClosed
        }
    }

    /// Opens the next message from the other device, which must be the one
    /// expected next.
    public mutating func open(_ sealed: Data) throws(MindCryptoError) -> Data {
        guard !isClosed else { throw .transferChannelClosed }
        guard sealed.count >= 16 else { throw .transferRejected }
        let position = received
        do {
            let box = try AES.GCM.SealedBox(nonce: Self.nonce(position), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
            let message = try AES.GCM.open(box, using: receiveKey, authenticating: associated(position))
            received += 1
            return message
        } catch {
            throw .transferRejected
        }
    }

    private static func nonce(_ position: UInt64) -> AES.GCM.Nonce {
        var bytes = Data(count: 4)
        withUnsafeBytes(of: position.bigEndian) { bytes.append(contentsOf: $0) }
        return try! AES.GCM.Nonce(data: bytes)
    }

    private func associated(_ position: UInt64) -> Data {
        var data = id
        withUnsafeBytes(of: position.bigEndian) { data.append(contentsOf: $0) }
        return data
    }
}
