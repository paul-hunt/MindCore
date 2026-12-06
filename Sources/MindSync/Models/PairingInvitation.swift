// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// What the pairing QR code holds (SECURITY_DESIGN.md §5.1): the displaying
/// device's ID and P-256 keys (`PairingDisplayer`) and a fresh one-time
/// 256-bit pairing secret.
///
/// The secret never goes to the server. Everything relayed afterwards is
/// encrypted and authenticated with it (`PairingChannel`), so the server can
/// neither read the pairing nor substitute a key.
///
/// Binary form: `"MMP"` · version · role · request ID (16) · device ID (16) ·
/// signing key (33) · key-agreement key (33) · secret (32) · expiry (8,
/// seconds since 1970). The QR text is `"MMPAIR:"` + base64url of that.
public struct PairingInvitation: Sendable, Hashable {
    public static let maximumLifetime: TimeInterval = 5 * 60
    static let version: UInt8 = 1
    static let magic = Data("MMP".utf8)
    static let textPrefix = "MMPAIR:"
    static let secretSize = 32
    static let keySize = 33
    /// The latest expiry a code may state (the end of the year 9999), so
    /// the seconds are exact as a `TimeInterval` and encode again unchanged.
    static let maximumExpirySeconds: UInt64 = 253_402_300_799

    public let requestID: UUID
    public let displayerRole: PairingRole
    public let displayer: PairingDisplayer
    let secret: Data
    /// The expiry the code states.
    public let expiresAt: Date
    /// When this device stops using the code: the stated expiry, but on the
    /// scanning device never more than 5 minutes after the scan, whatever
    /// the code states.
    public let usableUntil: Date

    /// A new invitation with a fresh secret.
    ///
    /// - Parameter requestID: The pending pairing request's ID (SECURITY_DESIGN.md §5.3).
    public static func create(
        requestID: UUID = UUID(),
        displayerRole: PairingRole,
        displayer: DevicePublicKeys,
        lifetime: TimeInterval = maximumLifetime,
        now: Date = .now
    ) -> PairingInvitation {
        let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let lifetime = min(max(lifetime, 1), maximumLifetime)
        return PairingInvitation(
            requestID: requestID,
            displayerRole: displayerRole,
            displayer: PairingDisplayer(displayer),
            secret: secret,
            expiresAt: Date(timeIntervalSince1970: (now.timeIntervalSince1970 + lifetime).rounded(.down))
        )
    }

    init(requestID: UUID, displayerRole: PairingRole, displayer: PairingDisplayer, secret: Data, expiresAt: Date, usableUntil: Date? = nil) {
        self.requestID = requestID
        self.displayerRole = displayerRole
        self.displayer = displayer
        self.secret = secret
        self.expiresAt = expiresAt
        self.usableUntil = min(expiresAt, usableUntil ?? expiresAt)
    }

    /// Reads a scanned QR code. It is used until the expiry it states, but
    /// for no more than 5 minutes from `scannedAt`, so a code stating a
    /// later expiry doesn't last longer.
    public init(text: String, scannedAt: Date = .now) throws(PairingError) {
        guard text.hasPrefix(Self.textPrefix), let data = Data(base64URL: String(text.dropFirst(Self.textPrefix.count))) else {
            throw .invalidCode
        }
        try self.init(binary: data, scannedAt: scannedAt)
    }

    init(binary data: Data, scannedAt: Date) throws(PairingError) {
        let bytes = [UInt8](data)
        let expected = Self.magic.count + 2 + 16 + 16 + Self.keySize * 2 + Self.secretSize + 8
        guard bytes.count == expected, Data(bytes[0..<3]) == Self.magic, bytes[3] == Self.version,
              let role = PairingRole(rawValue: bytes[4])
        else { throw .invalidCode }
        var offset = 5
        func take(_ count: Int) -> [UInt8] {
            defer { offset += count }
            return Array(bytes[offset..<offset + count])
        }
        let requestID = UUID(bytes: take(16))
        let deviceID = UUID(bytes: take(16))
        let keys = PairingDisplayer(deviceID: deviceID, signingKey: Data(take(Self.keySize)), keyAgreementKey: Data(take(Self.keySize)))
        let secret = Data(take(Self.secretSize))
        let seconds = take(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard keys.isWellFormed, seconds <= Self.maximumExpirySeconds else { throw .invalidCode }
        self.init(requestID: requestID, displayerRole: role, displayer: keys, secret: secret, expiresAt: Date(timeIntervalSince1970: TimeInterval(seconds)),
                  usableUntil: scannedAt.addingTimeInterval(Self.maximumLifetime))
    }

    /// The bytes in the QR code. Also authenticated by every pairing message,
    /// so a message only opens for the exact code that was shown.
    var binary: Data {
        var data = Self.magic
        data.append(Self.version)
        data.append(displayerRole.rawValue)
        data.append(requestID.rawBytes)
        data.append(displayer.deviceID.rawBytes)
        data.append(displayer.signingKey)
        data.append(displayer.keyAgreementKey)
        data.append(secret)
        data.appendBigEndian(Self.expirySeconds(expiresAt))
        return data
    }

    /// Whole seconds since 1970, within what a code may state.
    static func expirySeconds(_ date: Date) -> UInt64 {
        let seconds = date.timeIntervalSince1970.rounded(.down)
        guard seconds > 0 else { return 0 }
        return UInt64(exactly: seconds).map { min($0, maximumExpirySeconds) } ?? maximumExpirySeconds
    }

    /// The text to put in the QR code.
    public var text: String {
        Self.textPrefix + binary.base64URLEncodedString()
    }

    /// Whether this device no longer uses the code (`usableUntil`).
    public func isExpired(at date: Date = .now) -> Bool {
        date >= usableUntil
    }

    /// The same code: equal and hashed by what the QR code holds.
    public static func == (lhs: PairingInvitation, rhs: PairingInvitation) -> Bool {
        lhs.binary == rhs.binary
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(binary)
    }
}
