// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// `POST /v1/auth/challenge`: a random, single-use challenge the server
/// issued to this session, for five minutes (SECURITY_DESIGN.md §12.3).
///
/// What's signed binds the challenge to its purpose, the account, the
/// session's device ID and the expiry:
///
///     length-prefixed "milliMind.v1.server-challenge"
///     · length-prefixed purpose (UTF-8) · account ID (16 bytes)
///     · device ID (16 bytes) · length-prefixed challenge
///     · expiry (milliseconds since 1970, signed 64-bit big-endian)
///
/// The signature is hybrid (`HybridSigningKey`): a device signs with its
/// everyday key, the recovery key with its own.
public struct ServerChallenge: Sendable, Hashable, Decodable {
    public let challenge: Data
    /// Milliseconds since 1970, exactly as the server keeps it.
    public let expiresAt: Int64
    public let purpose: ChallengePurpose
    public let accountID: UUID
    public let deviceID: UUID

    public init(challenge: Data, expiresAt: Int64, purpose: ChallengePurpose, accountID: UUID, deviceID: UUID) {
        self.challenge = challenge
        self.expiresAt = expiresAt
        self.purpose = purpose
        self.accountID = accountID
        self.deviceID = deviceID
    }

    static let label = Data("milliMind.v1.server-challenge".utf8)

    /// The bytes the proof signs.
    public var signedContent: Data {
        var data = Data()
        data.appendLengthPrefixed(Self.label)
        data.appendLengthPrefixed(Data(purpose.rawValue.utf8))
        data.append(accountID.rawBytes)
        data.append(deviceID.rawBytes)
        data.appendLengthPrefixed(challenge)
        data.appendBigEndian(expiresAt)
        return data
    }

    /// The proof the server checks: the challenge and a signature over `signedContent`.
    func proof(signedBy key: HybridSigningKey) throws -> ChallengeProof {
        ChallengeProof(challenge: challenge, signature: try key.signature(for: signedContent))
    }
}

/// A signed challenge, as sent back.
struct ChallengeProof: Encodable {
    let challenge: Data
    let signature: Data
}
