// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import MindSync
import Testing
@testable import MindAPI

/// Work started under one sign-in never acts under the next one, even into
/// the same account: a retry isn't sent with the new token, a late refusal
/// doesn't end the new session, a late proof doesn't replace it, and a late
/// account deletion doesn't sign it out. Each test signs out and in again
/// while a call is with the server.
struct SignInChangeTests {
    let accountID = UUID()
    let deviceID = UUID()
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let key = try! HybridSigningKey(classical: .generate(preferSecureEnclave: false), postQuantum: .generate(preferSecureEnclave: false))

    /// The client, for a transport's handler to sign out and in with.
    final class Holder: @unchecked Sendable {
        var api: MindAPIClient!
    }

    func tokens(_ n: Int) -> String {
        let expiry = Int64(now.addingTimeInterval(900).timeIntervalSince1970 * 1000)
        return #"{"accountID":"\#(accountID.uuidString.lowercased())","accessToken":"access-\#(n)","accessTokenExpiresAt":\#(expiry),"refreshToken":"refresh-\#(n)"}"#
    }

    func challengeReply() -> String {
        #"{"challenge":"\#(Data(repeating: 7, count: 32).base64EncodedString())","expiresAt":1800000300000,"purpose":"device-session","accountID":"\#(accountID.uuidString)","deviceID":"\#(deviceID.uuidString)"}"#
    }

    /// A client signed in as access-1, whose transport answers sign-out,
    /// and sign-in with access-9; `handler` answers everything else.
    func signedIn(_ handler: @escaping @Sendable (URLRequest, Holder) async throws -> FakeTransport.Reply) -> (MindAPIClient, FakeTransport, MemoryCredentialStore) {
        let holder = Holder()
        let store = MemoryCredentialStore(APISession(accountID: accountID, accessToken: "access-1", accessTokenExpiresAt: now.addingTimeInterval(600), refreshToken: "refresh-1"))
        let signInAgain = tokens(9)
        let transport = FakeTransport { request, _ in
            switch request.url?.path() {
            case "/v1/auth/sign-out": (200, "{}", [:])
            case "/v1/auth/apple/exchange": (200, signInAgain, [:])
            default: try await handler(request, holder)
            }
        }
        let fixed = now
        let key = SessionKey(deviceID: deviceID, signingKey: key)
        let accountID = accountID
        let api = MindAPIClient(
            credentials: store,
            transport: transport,
            retry: RetryPolicy(maxAttempts: 3, baseDelay: 0.5, maxDelay: 8) { _ in },
            now: { fixed },
            sessionKeys: { $0 == accountID ? key : nil }
        )
        holder.api = api
        return (api, transport, store)
    }

    /// Signs out and in again, into the same account. As the person would:
    /// apart from the call in flight, which signing out may cancel.
    static func signInAgain(_ holder: Holder, deviceID: UUID) async throws {
        try await Task.detached {
            try await holder.api.signOut()
            try await holder.api.signIn(identityToken: "apple.jwt", rawNonce: "nonce", deviceID: deviceID)
        }.value
    }

    @Test func aRetryIsNotSentWithTheNextSignIn() async throws {
        let deviceID = deviceID
        let (api, transport, store) = signedIn { request, holder in
            if request.url?.path() == "/v1/sync/heads" {
                try await Self.signInAgain(holder, deviceID: deviceID)
                return (503, "{}", [:])
            }
            return (500, "{}", [:])
        }
        await #expect(throws: MindAPIError.notSignedIn) { try await api.heads() }
        #expect(await transport.paths() == ["/v1/sync/heads", "/v1/auth/sign-out", "/v1/auth/apple/exchange"])
        #expect(store.session?.accessToken == "access-9")
    }

    @Test func aLateRefusalDoesNotEndTheNextSignIn() async throws {
        let deviceID = deviceID
        let (api, _, store) = signedIn { _, holder in
            try await Self.signInAgain(holder, deviceID: deviceID)
            return (401, #"{"error":"device_revoked"}"#, [:])
        }
        await #expect(throws: MindAPIError.notSignedIn) { try await api.heads() }
        #expect(store.session?.accessToken == "access-9")
        #expect(try await api.accountID() == accountID)
    }

    @Test func aLateProofDoesNotReplaceTheNextSignIn() async throws {
        let deviceID = deviceID
        let challenge = challengeReply()
        let proven = tokens(2)
        let (api, _, store) = signedIn { request, holder in
            switch request.url?.path() {
            case "/v1/auth/challenge": return (201, challenge, [:])
            case "/v1/auth/device-proof":
                try await Self.signInAgain(holder, deviceID: deviceID)
                return (200, proven, [:])
            default: return (403, #"{"error":"device_proof_required"}"#, [:])
            }
        }
        await #expect(throws: MindAPIError.notSignedIn) { try await api.heads() }
        #expect(store.session?.accessToken == "access-9")
    }

    @Test func aLateDeletionDoesNotSignOutTheNextSignIn() async throws {
        let deviceID = deviceID
        let (api, _, store) = signedIn { _, holder in
            try await Self.signInAgain(holder, deviceID: deviceID)
            return (200, "{}", [:])
        }
        await #expect(throws: MindAPIError.notSignedIn) { try await api.deleteAccount() }
        #expect(store.session?.accessToken == "access-9")
    }

    /// The proof's own calls aren't proved again, which would wait on itself.
    @Test(.timeLimit(.minutes(1))) func theProofsOwnCallsAreNotProved() async throws {
        let (api, transport, _) = signedIn { _, _ in
            (403, #"{"error":"device_proof_required"}"#, [:])
        }
        await #expect(throws: MindAPIError.server(status: 403, code: "device_proof_required")) { try await api.heads() }
        #expect(await transport.paths() == ["/v1/sync/heads", "/v1/auth/challenge"])
    }

    /// Signing out stops a proof under way: it isn't kept afterwards.
    @Test func signingOutStopsAProof() async throws {
        let challenge = challengeReply()
        let proven = tokens(2)
        let (api, _, store) = signedIn { request, holder in
            switch request.url?.path() {
            case "/v1/auth/challenge": return (201, challenge, [:])
            case "/v1/auth/device-proof":
                try await holder.api.signOut()
                return (200, proven, [:])
            default: return (403, #"{"error":"device_proof_required"}"#, [:])
            }
        }
        await #expect(throws: MindAPIError.notSignedIn) { try await api.heads() }
        #expect(store.session == nil)
        #expect(try await api.accountID() == nil)
    }
}
