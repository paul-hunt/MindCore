// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import MindSync
import Testing
@testable import MindAPI

/// Sessions prove the listed device's everyday key when the server asks
/// (SECURITY_DESIGN.md §12.3; server and app review finding 1), a removed
/// device's sign-in hands back the list to check (finding 11), and the
/// device list is read a page at a time (finding 2).
struct DeviceProofTests {
    let accountID = UUID()
    let deviceID = UUID()
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let key = try! HybridSigningKey(classical: .generate(preferSecureEnclave: false), postQuantum: .generate(preferSecureEnclave: false))

    func session(access: String = "access-1", refresh: String = "refresh-1") -> APISession {
        APISession(accountID: accountID, accessToken: access, accessTokenExpiresAt: now.addingTimeInterval(600), refreshToken: refresh)
    }

    func client(_ transport: FakeTransport, store: MemoryCredentialStore, keys: SessionKeyProvider? = nil) -> MindAPIClient {
        let fixed = now
        return MindAPIClient(
            credentials: store,
            transport: transport,
            retry: RetryPolicy(maxAttempts: 3, baseDelay: 0.5, maxDelay: 8) { _ in },
            now: { fixed },
            sessionKeys: keys
        )
    }

    func provider() -> SessionKeyProvider {
        let key = SessionKey(deviceID: deviceID, signingKey: key)
        let accountID = accountID
        return { requested in requested == accountID ? key : nil }
    }

    func challengeReply(purpose: ChallengePurpose = .deviceSession, deviceID: UUID? = nil) -> String {
        #"{"challenge":"\#(Data(repeating: 7, count: 32).base64EncodedString())","expiresAt":1800000300000,"purpose":"\#(purpose.rawValue)","accountID":"\#(accountID.uuidString)","deviceID":"\#((deviceID ?? self.deviceID).uuidString)"}"#
    }

    func tokens(_ n: Int, extra: String = "") -> String {
        let expiry = Int64(now.addingTimeInterval(900).timeIntervalSince1970 * 1000)
        return #"{"accountID":"\#(accountID.uuidString.lowercased())","accessToken":"access-\#(n)","accessTokenExpiresAt":\#(expiry),"refreshToken":"refresh-\#(n)"\#(extra)}"#
    }

    static func json(_ request: URLRequest) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data())) as? [String: Any] ?? [:]
    }

    // MARK: Signed content

    /// The server's test "the proof's signed content matches MindCore's" uses the same inputs.
    @Test func signedContentIsStable() throws {
        let challenge = ServerChallenge(
            challenge: Data(repeating: 7, count: 32), expiresAt: 1_800_000_000_000, purpose: .deviceSession,
            accountID: try #require(UUID(uuidString: "00000000-0000-0000-0000-000000000001")),
            deviceID: try #require(UUID(uuidString: "00000000-0000-0000-0000-000000000002"))
        )
        let hex = challenge.signedContent.map { String(format: "%02x", $0) }.joined()
        #expect(hex == "0000001d6d696c6c694d696e642e76312e7365727665722d6368616c6c656e6765"
            + "0000000e6465766963652d73657373696f6e"
            + "00000000000000000000000000000001" + "00000000000000000000000000000002"
            + "00000020" + String(repeating: "07", count: 32)
            + "000001a3185c5000")
    }

    // MARK: Proof

    @Test func aProofIsMadeWhenAskedAndTheCallTriedAgain() async throws {
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { request, _ in
            switch (request.url?.path(), request.value(forHTTPHeaderField: "Authorization")) {
            case ("/v1/sync/heads", "Bearer access-1"): (403, #"{"error":"device_proof_required"}"#, [:])
            case ("/v1/sync/heads", "Bearer access-2"): (200, #"{"heads":[]}"#, [:])
            case ("/v1/auth/challenge", _): (201, self.challengeReply(), [:])
            case ("/v1/auth/device-proof", "Bearer access-1"): (200, self.tokens(2), [:])
            default: (500, "{}", [:])
            }
        }
        let api = client(transport, store: store, keys: provider())

        #expect(try await api.heads().isEmpty)
        #expect(await transport.paths() == ["/v1/sync/heads", "/v1/auth/challenge", "/v1/auth/device-proof", "/v1/sync/heads"])
        #expect(store.session?.accessToken == "access-2")

        let requests = await transport.requests
        #expect(Self.json(requests[1]) as? [String: String] == ["purpose": "device-session"])
        // Signed with the everyday key, over the challenge as issued.
        let proof = Self.json(requests[2])
        let signature = try #require(Data(base64Encoded: proof["signature"] as? String ?? ""))
        let issued = try JSONDecoder().decode(ServerChallenge.self, from: Data(challengeReply().utf8))
        #expect(key.publicKey.isValidSignature(signature, for: issued.signedContent))
        #expect(proof["challenge"] as? String == Data(repeating: 7, count: 32).base64EncodedString())
    }

    @Test func withoutKeysOrAfterOneProofTheRefusalIsPassedOn() async throws {
        let challenge = challengeReply()
        let proven = tokens(2)
        let handler: FakeTransport.Handler = { request, _ in
            switch request.url?.path() {
            case "/v1/auth/challenge": (201, challenge, [:])
            case "/v1/auth/device-proof": (200, proven, [:])
            default: (403, #"{"error":"device_proof_required"}"#, [:])
            }
        }
        let refusing = FakeTransport(handler)
        // No keys: nothing to prove with.
        await #expect(throws: MindAPIError.server(status: 403, code: "device_proof_required")) {
            try await client(refusing, store: MemoryCredentialStore(session())).heads()
        }
        #expect(await refusing.paths() == ["/v1/sync/heads"])

        // Proved once and refused again: no loop.
        let again = FakeTransport(handler)
        await #expect(throws: MindAPIError.server(status: 403, code: "device_proof_required")) {
            try await client(again, store: MemoryCredentialStore(session()), keys: provider()).heads()
        }
        #expect(await again.paths() == ["/v1/sync/heads", "/v1/auth/challenge", "/v1/auth/device-proof", "/v1/sync/heads"])
    }

    @Test func aChallengeForAnotherDeviceIsNotSigned() async throws {
        let transport = FakeTransport { request, _ in
            switch request.url?.path() {
            case "/v1/auth/challenge": (201, self.challengeReply(deviceID: UUID()), [:])
            default: (403, #"{"error":"device_proof_required"}"#, [:])
            }
        }
        await #expect(throws: MindAPIError.invalidResponse) {
            try await client(transport, store: MemoryCredentialStore(session()), keys: provider()).heads()
        }
        #expect(await !transport.paths().contains("/v1/auth/device-proof"))
    }

    // MARK: Deletion

    @Test func theRecoveryKeyCanApproveDeletingTheAccount() async throws {
        let recovery = try HybridSigningKey(classical: .generate(preferSecureEnclave: false), postQuantum: .generate(preferSecureEnclave: false))
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { request, _ in
            request.url?.path() == "/v1/auth/challenge" ? (201, self.challengeReply(purpose: .deleteAccount), [:]) : (200, #"{"appleAuthorization":"not_sent"}"#, [:])
        }
        try await client(transport, store: store).deleteAccount(recoveryKey: recovery)
        #expect(store.session == nil)

        let requests = await transport.requests
        #expect(Self.json(requests[0]) as? [String: String] == ["purpose": "delete-account"])
        let body = Self.json(requests[1])
        #expect(body["appleAuthorizationCode"] == nil)
        let proof = try #require(body["recoveryProof"] as? [String: String])
        let issued = try JSONDecoder().decode(ServerChallenge.self, from: Data(challengeReply(purpose: .deleteAccount).utf8))
        #expect(recovery.publicKey.isValidSignature(try #require(Data(base64Encoded: proof["signature"] ?? "")), for: issued.signedContent))
    }

    /// A spent or expired challenge isn't a dead session: no renewal, no
    /// second try with the same proof, and the session stays (D80).
    @Test func aRefusedChallengeIsNotRenewedOrSentAgain() async throws {
        let recovery = try HybridSigningKey(classical: .generate(preferSecureEnclave: false), postQuantum: .generate(preferSecureEnclave: false))
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { request, _ in
            switch request.url?.path() {
            case "/v1/auth/challenge": (201, self.challengeReply(purpose: .deleteAccount), [:])
            case "/v1/auth/refresh": (200, self.tokens(2), [:])
            default: (401, #"{"error":"invalid_challenge"}"#, [:])
            }
        }
        await #expect(throws: MindAPIError.server(status: 401, code: "invalid_challenge")) {
            try await client(transport, store: store).deleteAccount(recoveryKey: recovery)
        }
        #expect(await transport.paths() == ["/v1/auth/challenge", "/v1/account"])
        #expect(store.session?.accessToken == "access-1")
    }

    /// Words that aren't this account's: the server's 422 is passed on and
    /// nothing is forgotten here (D80).
    @Test func someoneElsesRecoveryKeyIsRefusedAndTheSessionStays() async throws {
        let recovery = try HybridSigningKey(classical: .generate(preferSecureEnclave: false), postQuantum: .generate(preferSecureEnclave: false))
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { request, _ in
            request.url?.path() == "/v1/auth/challenge" ? (201, self.challengeReply(purpose: .deleteAccount), [:]) : (422, #"{"error":"bad_signature"}"#, [:])
        }
        await #expect(throws: MindAPIError.server(status: 422, code: "bad_signature")) {
            try await client(transport, store: store).deleteAccount(recoveryKey: recovery)
        }
        #expect(store.session != nil)
    }

    // MARK: Removed device

    @Test func aRemovedDeviceGetsTheListToCheckAndNoSession() async throws {
        let store = MemoryCredentialStore()
        let transport = FakeTransport { request, _ in
            request.url?.path() == "/v1/devices/list"
                ? (200, #"{"entries":[],"head":null,"hasMore":false}"#, [:])
                : (200, self.tokens(1, extra: #","deviceRevoked":true"#), [:])
        }
        let api = client(transport, store: store, keys: provider())
        await #expect(throws: MindAPIError.deviceRevoked(accountID: accountID, deviceList: [])) {
            try await api.signIn(identityToken: "apple.jwt", rawNonce: "n", deviceID: deviceID)
        }
        #expect(store.session == nil)
        #expect(try await api.accountID() == nil)
        #expect(await transport.requests.last?.value(forHTTPHeaderField: "Authorization") == "Bearer access-1")
    }

    // MARK: Paging

    @Test func theDeviceListIsReadPageByPage() async throws {
        let entries = (1...3).map { DeviceListEntry(seq: UInt64($0), prevEntryHash: Data(count: 32), action: .rotateEpoch, signerDeviceID: nil, timestamp: Date(timeIntervalSince1970: 1_800_000_000), signature: Data()) }
        let encoded = try entries.map { String(decoding: try JSONEncoder.mindAPI.encode($0), as: UTF8.self) }
        let transport = FakeTransport { request, _ in
            let after = request.url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false) }?.queryItems?.first { $0.name == "after" }?.value
            return after == "0"
                ? (200, #"{"entries":[\#(encoded[0]),\#(encoded[1])],"head":{"seq":3,"entryHash":"AA=="},"hasMore":true}"#, [:])
                : (200, #"{"entries":[\#(encoded[2])],"head":{"seq":3,"entryHash":"AA=="},"hasMore":false}"#, [:])
        }
        let page = try await client(transport, store: MemoryCredentialStore(session())).deviceList()
        #expect(page.entries.map(\.seq) == [1, 2, 3])
        #expect(!page.hasMore)
        #expect(await transport.requests.count == 2)

        // A page that says there's more but doesn't move on is refused.
        let stuck = FakeTransport { _, _ in (200, #"{"entries":[],"head":null,"hasMore":true}"#, [:]) }
        await #expect(throws: MindAPIError.invalidResponse) { try await client(stuck, store: MemoryCredentialStore(session())).deviceList() }
    }
}
