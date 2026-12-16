// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// The encrypted, authenticated channel between two pairing devices, relayed
/// by the server but readable and forgeable only with the QR code's secret
/// (SECURITY_DESIGN.md §5.2).
///
/// The scanning device opens it with one HPKE message in PSK mode (RFC 9180:
/// DHKEM(P-256), HKDF-SHA256, AES-256-GCM) to the displaying device's
/// key-agreement key, with the pairing secret as the PSK and the whole QR
/// code as associated data. So the first message opens only on the device
/// that showed the code, and only for someone who saw it. Later messages, in
/// both directions, use AES-GCM keys exported from that HPKE context, with a
/// counter as the nonce: a message replayed, dropped or reordered is refused.
///
/// Both ends also derive `confirmationCode` from that context, for the two
/// screens to show side by side (§5.4). Non-copyable: the counters are the
/// nonces, so a copy that sealed again would reuse one. A failure to seal
/// closes the channel for good (`channelClosed`): it never carries on with a
/// counter that may already have been used.
public struct PairingChannel: ~Copyable, Sendable {
    static let ciphersuite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
    static let info = Data("milliMind pairing v1".utf8)
    static let encapsulatedKeySize = 65

    public let invitation: PairingInvitation
    /// Six digits both ends of this channel derive, and nobody else: shown
    /// on both screens, so the person can check the device asking to join
    /// is the one in their hand (SECURITY_DESIGN.md §5.4).
    public let confirmationCode: String
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    var sent: UInt64 = 0
    private var received: UInt64 = 0
    private var isClosed = false

    /// Scanner side: checks the code, then seals the first message to the
    /// device that showed it. Send the returned bytes through the relay.
    public static func start(scanning invitation: PairingInvitation, firstMessage: Data, now: Date = .now) throws(PairingError) -> PairingOpening {
        guard !invitation.isExpired(at: now) else { throw .expired }
        do {
            let publicKey = try P256.KeyAgreement.PublicKey(compressedRepresentation: invitation.displayer.keyAgreementKey)
            var sender = try HPKE.Sender(
                recipientKey: publicKey, ciphersuite: ciphersuite, info: info,
                presharedKey: SymmetricKey(data: invitation.secret), presharedKeyIdentifier: invitation.requestID.rawBytes
            )
            let ciphertext = try sender.seal(firstMessage, authenticating: invitation.binary)
            let root = try sender.exportSecret(context: Data("milliMind pairing channel v1".utf8), outputByteCount: 32)
            return PairingOpening(channel: PairingChannel(invitation: invitation, root: root, isScanner: true),
                                  message: sender.encapsulatedKey + ciphertext)
        } catch {
            throw .invalidMessage
        }
    }

    /// Displayer side: opens the scanner's first message.
    ///
    /// - Parameter keyAgreementKey: This device's key, whose public half is in the code.
    static func accept(_ sealed: Data, for invitation: PairingInvitation, keyAgreementKey: DeviceKeyAgreementKey, now: Date) throws(PairingError) -> PairingOpening {
        guard !invitation.isExpired(at: now) else { throw .expired }
        guard keyAgreementKey.publicKey == invitation.displayer.keyAgreementKey else { throw .keyMismatch }
        guard sealed.count > encapsulatedKeySize else { throw .invalidMessage }
        let bytes = Data(sealed)
        do {
            var recipient = try keyAgreementKey.recipient(
                ciphersuite: ciphersuite, info: info,
                encapsulatedKey: bytes.prefix(encapsulatedKeySize),
                presharedKey: SymmetricKey(data: invitation.secret), presharedKeyIdentifier: invitation.requestID.rawBytes
            )
            let message = try recipient.open(bytes.dropFirst(encapsulatedKeySize), authenticating: invitation.binary)
            let root = try recipient.exportSecret(context: Data("milliMind pairing channel v1".utf8), outputByteCount: 32)
            return PairingOpening(channel: PairingChannel(invitation: invitation, root: root, isScanner: false), message: message)
        } catch {
            throw .invalidMessage
        }
    }

    private init(invitation: PairingInvitation, root: SymmetricKey, isScanner: Bool) {
        self.invitation = invitation
        let toDisplayer = Self.directionKey(root, "scanner-to-displayer")
        let toScanner = Self.directionKey(root, "displayer-to-scanner")
        sendKey = isScanner ? toDisplayer : toScanner
        receiveKey = isScanner ? toScanner : toDisplayer
        confirmationCode = Self.confirmationCode(root)
    }

    /// Six decimal digits from the channel's root secret.
    static func confirmationCode(_ root: SymmetricKey) -> String {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: root, info: Data("milliMind pairing confirmation code v1".utf8), outputByteCount: 8)
        let value = key.withUnsafeBytes { $0.reduce(UInt64(0)) { $0 << 8 | UInt64($1) } }
        let digits = String(value % 1_000_000)
        return String(repeating: "0", count: 6 - digits.count) + digits
    }

    /// Seals the next message: counter (8 bytes) · ciphertext · tag.
    public mutating func seal(_ message: Data) throws(PairingError) -> Data {
        guard !isClosed else { throw .channelClosed }
        guard sent < .max else {
            isClosed = true
            throw .channelClosed
        }
        sent += 1
        do {
            let box = try AES.GCM.seal(message, using: sendKey, nonce: Self.nonce(sent), authenticating: associatedData(sent))
            var data = Data()
            data.appendBigEndian(sent)
            return data + box.ciphertext + box.tag
        } catch {
            isClosed = true
            throw .channelClosed
        }
    }

    /// Opens the next message from the other device.
    public mutating func open(_ sealed: Data) throws(PairingError) -> Data {
        guard !isClosed else { throw .channelClosed }
        let bytes = [UInt8](sealed)
        guard bytes.count >= 8 + 16 else { throw .invalidMessage }
        let counter = bytes[0..<8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard counter == received + 1 else { throw .outOfOrder }
        do {
            let box = try AES.GCM.SealedBox(nonce: Self.nonce(counter), ciphertext: bytes[8..<(bytes.count - 16)], tag: bytes[(bytes.count - 16)...])
            let message = try AES.GCM.open(box, using: receiveKey, authenticating: associatedData(counter))
            received = counter
            return message
        } catch {
            throw .invalidMessage
        }
    }

    private func associatedData(_ counter: UInt64) -> Data {
        var data = invitation.requestID.rawBytes
        data.appendBigEndian(counter)
        return data
    }

    private static func nonce(_ counter: UInt64) -> AES.GCM.Nonce {
        var data = Data(count: 4)
        data.appendBigEndian(counter)
        return try! AES.GCM.Nonce(data: data)
    }

    private static func directionKey(_ root: SymmetricKey, _ label: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: root, info: Data("milliMind pairing \(label)".utf8), outputByteCount: 32)
    }
}
