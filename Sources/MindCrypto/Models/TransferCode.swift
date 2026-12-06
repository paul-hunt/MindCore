// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The one-time code for moving a journal straight from one device to
/// another without sync (SECURITY_DESIGN.md §10.2): shown as a QR code on the old
/// device and scanned by the new one, and the only thing that authenticates
/// the link between them. It names the transfer (so the new device finds
/// the right one on the local network) and carries a 256-bit secret both
/// ends derive their keys from. It lasts 5 minutes from when it was made
/// or scanned (`isExpired`): `TransferHandshake` starts no connection after
/// that. It is never stored.
public struct TransferCode: Sendable, Equatable {
    /// Names the transfer on the local network; not secret.
    public let id: String
    public let secret: Data
    public let createdAt: Date

    public static let lifetime: TimeInterval = 5 * 60
    static let prefix = "millimind-transfer:1:"
    static let idAlphabet = Array("abcdefghijkmnpqrstuvwxyz23456789")

    public init(id: String, secret: Data, createdAt: Date = .now) {
        self.id = id
        self.secret = secret
        self.createdAt = createdAt
    }

    /// A fresh code: an 8-character ID and 32 random bytes.
    public static func generate(now: Date = .now) -> TransferCode {
        var generator = SystemRandomNumberGenerator()
        let id = String((0..<8).map { _ in idAlphabet.randomElement(using: &generator)! })
        return TransferCode(id: id, secret: Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }), createdAt: now)
    }

    /// What the QR code holds: "millimind-transfer:1:<id>:<secret, base64url>".
    public var payload: String {
        Self.prefix + id + ":" + secret.base64URLEncoded
    }

    /// Reads a scanned code. The time it was scanned is when it starts,
    /// since the two devices' clocks needn't agree.
    public init(payload: String, scannedAt: Date = .now) throws(MindCryptoError) {
        guard payload.hasPrefix(Self.prefix) else { throw .invalidTransferCode }
        let parts = payload.dropFirst(Self.prefix.count).split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[0].count == 8, parts[0].allSatisfy({ Self.idAlphabet.contains($0) }),
              let secret = Data(base64URLEncoded: String(parts[1])), secret.count == 32
        else { throw .invalidTransferCode }
        self.init(id: String(parts[0]), secret: secret, createdAt: scannedAt)
    }

    /// Whether more than 5 minutes have passed since this device made or
    /// scanned the code.
    public func isExpired(at now: Date = .now) -> Bool {
        now.timeIntervalSince(createdAt) > Self.lifetime
    }
}

extension Data {
    var base64URLEncoded: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URLEncoded text: String) {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        self.init(base64Encoded: base64)
    }
}
