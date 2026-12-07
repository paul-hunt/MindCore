// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// Every endpoint the client may call (SECURITY_DESIGN.md §12). There are no others.
public enum Endpoint: Sendable, Hashable {
    case appleExchange
    case refresh
    case signOut
    /// A challenge for proving this session's device, or for the recovery
    /// key to approve deleting the account (SECURITY_DESIGN.md §12.3).
    case sessionChallenge
    /// The signed challenge, for a proven session.
    case deviceProof
    case deleteAccount
    case deviceList(after: UInt64)
    case appendDeviceListEntry
    case createPairingRequest
    case pairingMessages(requestID: UUID, after: Int)
    case postPairingMessage(requestID: UUID)
    case closePairingRequest(requestID: UUID)
    case keyEnvelopes
    case postKeyEnvelopes
    case keyHistory
    case postKeyHistory
    case push
    case pull(after: UInt64, limit: Int)
    case heads
    case compaction
    case postCompaction
    case usage
    case claimJob
    case completeJob(id: UUID)
    case releaseJob(id: UUID)
    case entitlements
    case reportTransaction
    case recoveryEnvelope
    case storeRecoveryEnvelope
    /// One chunk of a large object (SECURITY_DESIGN.md §7.7).
    case uploadLargeObjectChunk(objectID: UUID, index: Int)
    case largeObjectChunk(objectID: UUID, index: Int)

    public var method: HTTPMethod {
        switch self {
        case .deviceList, .pairingMessages, .keyEnvelopes, .keyHistory, .pull, .heads, .compaction, .usage, .entitlements, .recoveryEnvelope, .largeObjectChunk:
            .get
        case .closePairingRequest, .deleteAccount:
            .delete
        default:
            .post
        }
    }

    /// Whether sending it twice can't repeat its effect, so it may be retried
    /// after a lost reply. GETs and DELETEs; pushes, device-list entries and
    /// key envelopes, compactions, the recovery envelope and App Store transactions, which
    /// the server accepts again by content; job claims (claiming a lease
    /// this device holds renews it), completions and releases, which the
    /// server accepts again for the same lease; pairing
    /// calls and the refresh, which carry an `Idempotency-Key` or are
    /// covered by the server's retry window; challenges, of which a spare
    /// one simply expires; large-object chunk uploads,
    /// which the server stores again until the object is attached. Not the Apple exchange: its
    /// nonce works once. Not sign-out: it's tried once, so signing out
    /// never waits on the network. Not a device proof: its challenge works
    /// once, so a proof whose reply was lost is made again from a new one.
    public var isRetrySafe: Bool {
        switch self {
        case .appleExchange, .signOut, .deviceProof:
            false
        default:
            true
        }
    }

    /// The longest response accepted for most calls: far more than a device
    /// list, key history or pairing messages need.
    public static let defaultMaximumResponseSize = 16 << 20

    /// The longest response body accepted for this call (SECURITY_DESIGN.md
    /// §12.2). A longer one is refused before it is held whole, so a server
    /// can't make a device buffer without limit. A page of envelopes can
    /// legitimately be larger than this; `MindAPIClient.pull` then asks for
    /// fewer at a time.
    public var maximumResponseSize: Int {
        switch self {
        case .pull: 32 << 20
        case .largeObjectChunk: 4 << 20
        default: Self.defaultMaximumResponseSize
        }
    }

    /// The server's rate-limit group for this call (SECURITY_DESIGN.md §12.5):
    /// after a 429, calls in the same group wait until it says, others
    /// carry on.
    var rateLimitGroup: String {
        switch self {
        case .appleExchange, .refresh, .signOut: "auth"
        case .sessionChallenge, .deviceProof: "proof"
        case .deleteAccount: "account"
        case .createPairingRequest, .pairingMessages, .postPairingMessage, .closePairingRequest: "relay"
        case .claimJob, .completeJob, .releaseJob: "jobs"
        case .appendDeviceListEntry: "list"
        case .deviceList, .keyEnvelopes, .postKeyEnvelopes, .keyHistory, .postKeyHistory, .push, .pull, .heads,
             .compaction, .postCompaction, .usage, .entitlements, .reportTransaction, .recoveryEnvelope, .storeRecoveryEnvelope,
             .uploadLargeObjectChunk, .largeObjectChunk: "sync"
        }
    }

    public var path: String {
        switch self {
        case .appleExchange: "/v1/auth/apple/exchange"
        case .refresh: "/v1/auth/refresh"
        case .signOut: "/v1/auth/sign-out"
        case .sessionChallenge: "/v1/auth/challenge"
        case .deviceProof: "/v1/auth/device-proof"
        case .deleteAccount: "/v1/account"
        case .deviceList, .appendDeviceListEntry: "/v1/devices/list"
        case .createPairingRequest: "/v1/pairing/requests"
        case .pairingMessages(let id, _), .postPairingMessage(let id): "/v1/pairing/requests/\(id.uuidString.lowercased())/messages"
        case .closePairingRequest(let id): "/v1/pairing/requests/\(id.uuidString.lowercased())"
        case .keyEnvelopes, .postKeyEnvelopes: "/v1/keys/envelopes"
        case .keyHistory, .postKeyHistory: "/v1/keys/history"
        case .push: "/v1/sync/push"
        case .pull: "/v1/sync/pull"
        case .heads: "/v1/sync/heads"
        case .compaction, .postCompaction: "/v1/sync/compaction"
        case .usage: "/v1/sync/usage"
        case .claimJob: "/v1/jobs/claim"
        case .completeJob(let id): "/v1/jobs/\(id.uuidString.lowercased())/complete"
        case .releaseJob(let id): "/v1/jobs/\(id.uuidString.lowercased())/release"
        case .entitlements: "/v1/entitlements"
        case .reportTransaction: "/v1/entitlements/transactions"
        case .recoveryEnvelope, .storeRecoveryEnvelope: "/v1/backup/recovery-envelope"
        case .uploadLargeObjectChunk(let id, let index), .largeObjectChunk(let id, let index): "/v1/objects/\(id.uuidString.lowercased())/chunks/\(index)"
        }
    }

    public var queryItems: [URLQueryItem] {
        switch self {
        case .deviceList(let after):
            [URLQueryItem(name: "after", value: String(after))]
        case .pairingMessages(_, let after):
            [URLQueryItem(name: "after", value: String(after))]
        case .pull(let after, let limit):
            [URLQueryItem(name: "after", value: String(after)), URLQueryItem(name: "limit", value: String(limit))]
        default:
            []
        }
    }
}
