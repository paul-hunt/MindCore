// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import MindSync
import Testing
@testable import MindAPI

struct MindAPIClientTests {
    let accountID = UUID()
    let deviceID = UUID()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func session(expiresIn seconds: TimeInterval = 600, access: String = "access-1", refresh: String = "refresh-1") -> APISession {
        APISession(accountID: accountID, accessToken: access, accessTokenExpiresAt: now.addingTimeInterval(seconds), refreshToken: refresh)
    }

    func tokens(_ n: Int, accountID: UUID? = nil, expiresAt: Date? = nil) -> String {
        let expiry = Int64((expiresAt ?? now.addingTimeInterval(900)).timeIntervalSince1970 * 1000)
        let account = accountID.map { "\"accountID\":\"\($0.uuidString.lowercased())\"," } ?? ""
        return "{\(account)\"accessToken\":\"access-\(n)\",\"accessTokenExpiresAt\":\(expiry),\"refreshToken\":\"refresh-\(n)\"}"
    }

    func client(_ transport: FakeTransport, store: MemoryCredentialStore, sleeps: SleepLog = SleepLog()) -> MindAPIClient {
        let fixed = now
        return MindAPIClient(
            credentials: store,
            transport: transport,
            retry: RetryPolicy(maxAttempts: 3, baseDelay: 0.5, maxDelay: 8) { await sleeps.add($0) },
            now: { fixed }
        )
    }

    static func header(_ request: URLRequest, _ name: String) -> String? {
        request.value(forHTTPHeaderField: name)
    }

    static func json(_ request: URLRequest) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: request.httpBody ?? Data())) as? [String: Any] ?? [:]
    }

    // MARK: Sign in

    @Test func signInExchangesTheAppleTokenAndStoresTheSession() async throws {
        let accountID = self.accountID
        let transport = FakeTransport { _, _ in (200, self.tokens(1, accountID: accountID), [:]) }
        let store = MemoryCredentialStore()
        let api = client(transport, store: store)

        #expect(try await api.signIn(identityToken: "apple.jwt", rawNonce: "raw-nonce", deviceID: deviceID) == accountID)

        let request = try #require(await transport.requests.first)
        #expect(request.httpMethod == "POST")
        #expect(request.url?.absoluteString == "https://api.millimind.online/v1/auth/apple/exchange")
        #expect(Self.header(request, "Authorization") == nil)
        #expect(Self.header(request, "Idempotency-Key") != nil)
        let body = Self.json(request)
        #expect(body["identityToken"] as? String == "apple.jwt")
        #expect(body["nonce"] as? String == "raw-nonce")
        #expect(body["deviceID"] as? String == deviceID.uuidString.lowercased())
        #expect(store.session?.accessToken == "access-1")
        #expect(store.session?.refreshToken == "refresh-1")
        #expect(try await api.accountID() == accountID)
    }

    @Test func callsCarryTheAccessToken() async throws {
        let transport = FakeTransport { _, _ in (200, #"{"heads":[]}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        #expect(try await api.heads().isEmpty)
        #expect(Self.header(try #require(await transport.requests.first), "Authorization") == "Bearer access-1")
    }

    @Test func withoutASessionCallsFailBeforeTheNetwork() async throws {
        let transport = FakeTransport { _, _ in (200, "{}", [:]) }
        let api = client(transport, store: MemoryCredentialStore())
        await #expect(throws: MindAPIError.notSignedIn) { try await api.heads() }
        #expect(await transport.requests.isEmpty)
    }

    @Test func signOutForgetsTheSessionAndRevokesItOnTheServer() async throws {
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { _, _ in (204, "", [:]) }
        let api = client(transport, store: store)
        try await api.signOut()
        #expect(store.session == nil)
        #expect(try await api.accountID() == nil)

        let request = try #require(await transport.requests.first)
        #expect(request.url?.absoluteString == "https://api.millimind.online/v1/auth/sign-out")
        #expect(request.httpMethod == "POST")
        #expect(Self.header(request, "Authorization") == nil)
        #expect(Self.json(request)["refreshToken"] as? String == "refresh-1")
    }

    @Test func signOutOfflineStillSignsOutAndTriesOnce() async throws {
        let store = MemoryCredentialStore(session())
        let sleeps = SleepLog()
        let transport = FakeTransport { _, _ in throw URLError(.timedOut) }
        let api = client(transport, store: store, sleeps: sleeps)
        try await api.signOut()
        #expect(store.session == nil)
        #expect(await transport.requests.count == 1)
    }

    @Test func deletingTheAccountForgetsTheSession() async throws {
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { _, _ in (204, "", [:]) }
        let api = client(transport, store: store)
        try await api.deleteAccount()
        #expect(store.session == nil)

        let request = try #require(await transport.requests.first)
        #expect(request.url?.absoluteString == "https://api.millimind.online/v1/account")
        #expect(request.httpMethod == "DELETE")
        #expect(Self.header(request, "Authorization") == "Bearer access-1")
        #expect(request.httpBody == nil)
    }

    /// With a fresh Sign in with Apple code, the service revokes milliMind's
    /// authorization too, and says how it went.
    @Test func deletingWithAnAppleCodeSendsItAndReportsTheRevocation() async throws {
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { _, _ in (200, #"{"appleAuthorization":"revoked"}"#, [:]) }
        let api = client(transport, store: store)
        let revocation = try await api.deleteAccount(appleAuthorizationCode: "c1.0.abc")
        #expect(revocation == .revoked)
        #expect(store.session == nil)
        let request = try #require(await transport.requests.first)
        #expect(request.httpMethod == "DELETE")
        #expect(Self.json(request) as? [String: String] == ["appleAuthorizationCode": "c1.0.abc"])

        let other = FakeTransport { _, _ in (200, #"{"appleAuthorization":"something_new"}"#, [:]) }
        #expect(try await client(other, store: MemoryCredentialStore(session())).deleteAccount(appleAuthorizationCode: "c2") == nil)
    }

    /// The reply was lost and it's sent again: already gone counts as done,
    /// without trying to renew.
    @Test func anAccountAlreadyDeletedCountsAsDeleted() async throws {
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { _, _ in (401, #"{"error":"account_deleted"}"#, [:]) }
        let api = client(transport, store: store)
        try await api.deleteAccount()
        #expect(store.session == nil)
        #expect(await transport.requests.count == 1)
    }

    @Test func aDeletedAccountEndsTheSessionOnOtherDevices() async throws {
        let store = MemoryCredentialStore(session())
        let transport = FakeTransport { _, _ in (401, #"{"error":"account_deleted"}"#, [:]) }
        let api = client(transport, store: store)
        await #expect(throws: MindAPIError.sessionEnded(reason: "account_deleted")) { _ = try await api.heads() }
        #expect(store.session == nil)
    }

    // MARK: Renewal

    @Test func renewsATokenThatIsAboutToExpire() async throws {
        let transport = FakeTransport { request, _ in
            request.url!.path() == "/v1/auth/refresh" ? (200, self.tokens(2), [:]) : (200, #"{"heads":[]}"#, [:])
        }
        let store = MemoryCredentialStore(session(expiresIn: 30))
        let api = client(transport, store: store)

        _ = try await api.heads()

        let requests = await transport.requests
        #expect(requests.map { $0.url!.path() } == ["/v1/auth/refresh", "/v1/sync/heads"])
        #expect(Self.json(requests[0])["refreshToken"] as? String == "refresh-1")
        #expect(Self.header(requests[0], "Authorization") == nil)
        #expect(Self.header(requests[1], "Authorization") == "Bearer access-2")
        #expect(store.session?.refreshToken == "refresh-2")
        #expect(store.session?.accountID == accountID)
    }

    /// Spending one refresh token twice ends the session, so concurrent calls
    /// must share a single renewal.
    @Test func concurrentCallsShareOneRenewal() async throws {
        let transport = FakeTransport { request, _ in
            if request.url!.path() == "/v1/auth/refresh" {
                try await Task.sleep(for: .milliseconds(50))
                return (200, self.tokens(2), [:])
            }
            return (200, #"{"heads":[]}"#, [:])
        }
        let api = client(transport, store: MemoryCredentialStore(session(expiresIn: 10)))

        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<6 {
                group.addTask { _ = try await api.heads() }
            }
            try await group.waitForAll()
        }

        let paths = await transport.paths()
        #expect(paths.filter { $0 == "/v1/auth/refresh" }.count == 1)
        #expect(paths.filter { $0 == "/v1/sync/heads" }.count == 6)
    }

    @Test func aRefusedTokenIsRenewedOnceThenRetried() async throws {
        let transport = FakeTransport { request, index in
            switch (request.url!.path(), index) {
            case ("/v1/sync/heads", 0): (401, #"{"error":"unauthorized"}"#, [:])
            case ("/v1/auth/refresh", _): (200, self.tokens(2), [:])
            default: (200, #"{"heads":[]}"#, [:])
            }
        }
        let api = client(transport, store: MemoryCredentialStore(session()))
        _ = try await api.heads()
        let requests = await transport.requests
        #expect(requests.map { $0.url!.path() } == ["/v1/sync/heads", "/v1/auth/refresh", "/v1/sync/heads"])
        #expect(Self.header(requests[2], "Authorization") == "Bearer access-2")
    }

    @Test func aSecondRefusalIsNotRetriedAgain() async throws {
        let transport = FakeTransport { request, _ in
            request.url!.path() == "/v1/auth/refresh" ? (200, self.tokens(2), [:]) : (401, #"{"error":"unauthorized"}"#, [:])
        }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.server(status: 401, code: "unauthorized")) { try await api.heads() }
        #expect(await transport.requests.count == 3)
    }

    @Test func aRefusedRefreshTokenEndsTheSession() async throws {
        let transport = FakeTransport { _, _ in (401, #"{"error":"refresh_token_reused"}"#, [:]) }
        let store = MemoryCredentialStore(session(expiresIn: 5))
        let api = client(transport, store: store)

        await #expect(throws: MindAPIError.sessionEnded(reason: "refresh_token_reused")) { try await api.heads() }
        #expect(store.session == nil)
        await #expect(throws: MindAPIError.notSignedIn) { try await api.heads() }
        #expect(await transport.requests.count == 1)
    }

    @Test func aRemovedDeviceEndsTheSession() async throws {
        let transport = FakeTransport { _, _ in (401, #"{"error":"device_revoked"}"#, [:]) }
        let store = MemoryCredentialStore(session())
        let api = client(transport, store: store)
        await #expect(throws: MindAPIError.sessionEnded(reason: "device_revoked")) { try await api.pull(after: 0) }
        #expect(store.session == nil)
    }

    /// The token's lifetime is measured against the server's clock, so a
    /// device clock that is an hour fast doesn't treat every token as expired.
    @Test func tokenExpiryFollowsTheServersClock() async throws {
        let serverNow = now.addingTimeInterval(-3600)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        let dateHeader = formatter.string(from: serverNow)
        let accountID = self.accountID
        let transport = FakeTransport { _, _ in
            (200, self.tokens(1, accountID: accountID, expiresAt: serverNow.addingTimeInterval(900)), ["Date": dateHeader])
        }
        let store = MemoryCredentialStore()
        try await client(transport, store: store).signIn(identityToken: "t", rawNonce: "n", deviceID: deviceID)
        #expect(store.session?.accessTokenExpiresAt == now.addingTimeInterval(900))
    }

    // MARK: Retries

    @Test func transientFailuresAreRetriedWithTheSameIdempotencyKey() async throws {
        let sleeps = SleepLog()
        let transport = FakeTransport { _, index in
            switch index {
            case 0: return (503, #"{"error":"internal_error"}"#, [:])
            case 1: throw URLError(.timedOut)
            default: return (200, #"{"accepted":[]}"#, [:])
            }
        }
        let api = client(transport, store: MemoryCredentialStore(session()), sleeps: sleeps)
        #expect(try await api.push([]).isEmpty)

        let keys = await transport.requests.map { Self.header($0, "Idempotency-Key") }
        #expect(keys.count == 3)
        #expect(Set(keys).count == 1)
        #expect(keys[0] != nil)
        #expect(await sleeps.values.count == 2)
    }

    @Test func eachCallGetsItsOwnIdempotencyKey() async throws {
        let transport = FakeTransport { _, _ in (201, #"{"index":1}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        let id = UUID()
        try await api.postPairingMessage(Data([1]), requestID: id)
        try await api.postPairingMessage(Data([1]), requestID: id)
        let keys = await transport.requests.compactMap { Self.header($0, "Idempotency-Key") }
        #expect(Set(keys).count == 2)
    }

    @Test func retriesStopAfterThreeAttempts() async throws {
        let transport = FakeTransport { _, _ in (500, #"{"error":"internal_error"}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.server(status: 500, code: "internal_error")) { try await api.pull(after: 0) }
        #expect(await transport.requests.count == 3)
    }

    @Test func networkFailuresBecomeNetworkAfterRetrying() async throws {
        let transport = FakeTransport { _, _ in throw URLError(.networkConnectionLost) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.network) { try await api.heads() }
        #expect(await transport.requests.count == 3)
    }

    /// The Apple exchange's nonce works once, so it is never sent twice.
    @Test func theAppleExchangeIsNeverRetried() async throws {
        let transport = FakeTransport { _, _ in (503, #"{"error":"internal_error"}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore())
        await #expect(throws: MindAPIError.server(status: 503, code: "internal_error")) {
            try await api.signIn(identityToken: "t", rawNonce: "n", deviceID: deviceID)
        }
        #expect(await transport.requests.count == 1)
    }

    /// A server that doesn't lead to a pinned root isn't tried again: a
    /// distinct error, after one attempt (SECURITY_DESIGN.md §12.6).
    @Test func anUntrustedServerFailsAtOnce() async throws {
        let transport = FakeTransport { _, _ in throw MindAPIError.untrustedServerCertificate }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.untrustedServerCertificate) { try await api.heads() }
        #expect(await transport.requests.count == 1)
    }

    @Test func offlineFailsAtOnce() async throws {
        let transport = FakeTransport { _, _ in throw URLError(.notConnectedToInternet) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.offline) { try await api.heads() }
        #expect(await transport.requests.count == 1)
    }

    @Test func retryAfterIsHonoured() async throws {
        let sleeps = SleepLog()
        let transport = FakeTransport { _, index in
            index == 0 ? (429, #"{"error":"too_many_pairing_requests"}"#, ["Retry-After": "2"]) : (201, #"{"requestID":"\#(UUID().uuidString)","expiresAt":1800000600000}"#, [:])
        }
        let api = client(transport, store: MemoryCredentialStore(session()), sleeps: sleeps)
        let ticket = try await api.createPairingRequest()
        #expect(ticket.expiresAt == Date(timeIntervalSince1970: 1_800_000_600))
        #expect(await sleeps.values == [2])
    }

    /// Security review 2026-12, finding 6c: a `Retry-After` that isn't a
    /// finite, non-negative number counts as absent, so the usual backoff
    /// applies instead of sleeping for `nan` seconds (which traps).
    @Test func aNonsenseRetryAfterIsIgnored() async throws {
        for value in ["nan", "inf", "-inf", "-5", "1e400"] {
            let sleeps = SleepLog()
            let transport = FakeTransport { _, index in
                index == 0 ? (503, #"{"error":"internal_error"}"#, ["Retry-After": value]) : (200, #"{"accepted":[]}"#, [:])
            }
            let api = client(transport, store: MemoryCredentialStore(session()), sleeps: sleeps)
            #expect(try await api.push([]).isEmpty)
            let slept = await sleeps.values
            #expect(slept.count == 1 && slept.allSatisfy { $0.isFinite && (0...8).contains($0) }, "Retry-After: \(value)")
        }
        // A huge but finite one is capped.
        #expect(RetryPolicy.standard.delay(after: 1, retryAfter: 1e300) == 8)
        #expect((0.25...0.5).contains(RetryPolicy.standard.delay(after: 1, retryAfter: .nan)))
        // A rate limit with one waits the default pause, and reports none.
        let transport = FakeTransport { _, _ in (429, #"{"error":"rate_limited"}"#, ["Retry-After": "nan"]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.rateLimited(retryAfter: nil)) { _ = try await api.heads() }
    }

    /// Security review 2026-12, finding 6d: a `serverSeq` above what any
    /// device can store makes the reply invalid, at the API boundary.
    @Test func aServerSeqOutOfRangeIsAnInvalidResponse() async throws {
        let tooLarge = UInt64(Int64.max) + 1
        let envelope = #"{"header":{"envelopeID":"\#(UUID().uuidString.lowercased())","authorDeviceID":"\#(UUID().uuidString.lowercased())","deviceSeq":1,"prevEnvelopeHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","keyEpoch":1},"ciphertext":"AQID","signature":"AQID","serverSeq":SEQ}"#
        for (path, body) in [
            ("/v1/sync/push", #"{"accepted":[{"envelopeID":"\#(UUID().uuidString)","serverSeq":\#(tooLarge)}]}"#),
            ("/v1/sync/pull", #"{"envelopes":[],"cursor":\#(tooLarge),"hasMore":false}"#),
            ("/v1/sync/pull", #"{"envelopes":[],"cursor":1,"hasMore":false,"compactedThrough":\#(UInt64.max)}"#),
            ("/v1/sync/pull", #"{"envelopes":[\#(envelope.replacingOccurrences(of: "SEQ", with: "\(tooLarge)"))],"cursor":1,"hasMore":false}"#),
        ] {
            let transport = FakeTransport { _, _ in (200, body, [:]) }
            let api = client(transport, store: MemoryCredentialStore(session()))
            await #expect(throws: MindAPIError.invalidResponse, "\(path)") {
                if path == "/v1/sync/push" { _ = try await api.push([]) } else { _ = try await api.pull(after: 0) }
            }
        }
        // The largest allowed one reads.
        let transport = FakeTransport { _, _ in (200, #"{"envelopes":[\#(envelope.replacingOccurrences(of: "SEQ", with: "\(Int64.max)"))],"cursor":\#(Int64.max),"hasMore":false}"#, [:]) }
        #expect(try await client(transport, store: MemoryCredentialStore(session())).pull(after: 0).cursor == UInt64(Int64.max))
    }

    static func envelope(_ serverSeq: UInt64) -> String {
        #"{"header":{"envelopeID":"\#(UUID().uuidString.lowercased())","authorDeviceID":"\#(UUID().uuidString.lowercased())","deviceSeq":1,"prevEnvelopeHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","keyEpoch":1},"ciphertext":"AQID","signature":"AQID","serverSeq":\#(serverSeq)}"#
    }

    /// Security review finding 14: a pull page has to move forward. A page
    /// whose envelopes go backwards, repeat, sit at or before the cursor,
    /// or outnumber the limit, or that says there's more with nothing in
    /// it, is refused, so a loop on `hasMore` can't run for ever.
    @Test func aPullPageThatDoesntMoveForwardIsRefused() async throws {
        let e = Self.envelope
        for body in [
            #"{"envelopes":[],"cursor":10,"hasMore":true}"#,
            #"{"envelopes":[\#(e(10))],"cursor":10,"hasMore":true}"#,
            #"{"envelopes":[\#(e(9))],"cursor":9,"hasMore":false}"#,
            #"{"envelopes":[\#(e(12)),\#(e(11))],"cursor":12,"hasMore":true}"#,
            #"{"envelopes":[\#(e(11)),\#(e(11))],"cursor":11,"hasMore":true}"#,
            #"{"envelopes":[\#(e(11)),\#(e(12))],"cursor":11,"hasMore":true}"#,
            #"{"envelopes":[\#(e(11)),\#(e(12)),\#(e(13))],"cursor":13,"hasMore":true}"#,
            #"{"envelopes":[\#(e(11).replacingOccurrences(of: #","serverSeq":11"#, with: ""))],"cursor":11,"hasMore":true}"#,
        ] {
            let transport = FakeTransport { _, _ in (200, body, [:]) }
            let api = client(transport, store: MemoryCredentialStore(session()))
            await #expect(throws: MindAPIError.invalidResponse, "\(body)") { _ = try await api.pull(after: 10, limit: 2) }
        }
        let transport = FakeTransport { _, _ in (200, #"{"envelopes":[\#(e(11)),\#(e(15))],"cursor":15,"hasMore":true}"#, [:]) }
        let page = try await client(transport, store: MemoryCredentialStore(session())).pull(after: 10, limit: 2)
        #expect(page.cursor == 15 && page.hasMore)
    }

    /// Security review finding 14: a response over the call's size limit is
    /// refused; a pull page that big is asked for again with fewer envelopes.
    @Test func anOversizedResponseIsRefusedAndAPullAsksForLess() async throws {
        let padding = String(repeating: "A", count: Endpoint.defaultMaximumResponseSize)
        let huge = FakeTransport { _, _ in (200, #"{"heads":[],"padding":"\#(padding)"}"#, [:]) }
        await #expect(throws: MindAPIError.responseTooLarge) { _ = try await client(huge, store: MemoryCredentialStore(session())).heads() }

        let big = String(repeating: "A", count: Endpoint.pull(after: 0, limit: 1).maximumResponseSize)
        let transport = FakeTransport { request, _ in
            let limit = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!.queryItems!.first { $0.name == "limit" }!.value!
            return limit == "200"
                ? (200, #"{"envelopes":[],"cursor":0,"hasMore":false,"padding":"\#(big)"}"#, [:])
                : (200, #"{"envelopes":[\#(Self.envelope(1))],"cursor":1,"hasMore":true}"#, [:])
        }
        let page = try await client(transport, store: MemoryCredentialStore(session())).pull(after: 0)
        #expect(page.cursor == 1)
        #expect(await transport.requests.map { $0.url!.query() ?? "" } == ["after=0&limit=200", "after=0&limit=25"])
    }

    /// A rate limit with a long wait isn't retried: it's passed on, and calls
    /// in the same group wait without the network until it's over. Other
    /// groups carry on.
    @Test func aLongRateLimitPausesItsGroupUntilRetryAfter() async throws {
        let clock = TestClock(now)
        let transport = FakeTransport { request, _ in
            request.url!.path() == "/v1/sync/heads" && clock.date < now.addingTimeInterval(300)
                ? (429, #"{"error":"rate_limited"}"#, ["Retry-After": "300"])
                : request.url!.path() == "/v1/sync/heads" ? (200, #"{"heads":[]}"#, [:])
                : (200, #"{"heldUntil":1800000600000}"#, [:])
        }
        let sleeps = SleepLog()
        let api = MindAPIClient(
            credentials: MemoryCredentialStore(session(expiresIn: 3600)),
            transport: transport,
            retry: RetryPolicy(maxAttempts: 3, baseDelay: 0.5, maxDelay: 8) { await sleeps.add($0) },
            now: { clock.date }
        )
        await #expect(throws: MindAPIError.rateLimited(retryAfter: 300)) { _ = try await api.heads() }
        #expect(await transport.requests.count == 1)
        #expect(await sleeps.values.isEmpty)

        clock.date = now.addingTimeInterval(120)
        await #expect(throws: MindAPIError.rateLimited(retryAfter: 180)) { _ = try await api.pull(after: 0) }
        #expect(await transport.requests.count == 1)
        // Jobs are another group.
        _ = try await api.claimJob(key: Data(count: 32))
        #expect(await transport.requests.count == 2)

        clock.date = now.addingTimeInterval(301)
        #expect(try await api.heads().isEmpty)
        #expect(await transport.requests.count == 3)
    }

    @Test func aFullAccountIsItsOwnErrorAndNotRetried() async throws {
        let transport = FakeTransport { _, _ in (507, #"{"error":"storage_full"}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.storageFull) { _ = try await api.push([]) }
        #expect(await transport.requests.count == 1)
    }

    @Test func largeObjectChunksGoUpAndComeDownAndPushesNameThem() async throws {
        let objectID = UUID()
        let chunk = Data(repeating: 7, count: 64)
        let transport = FakeTransport { request, _ in
            switch (request.httpMethod, request.url!.path()) {
            case ("GET", _): (200, #"{"chunk":"\#(chunk.base64EncodedString())"}"#, [:])
            case (_, "/v1/sync/push"): (200, #"{"accepted":[]}"#, [:])
            default: (201, #"{"stored":true}"#, [:])
            }
        }
        let api = client(transport, store: MemoryCredentialStore(session()))
        try await api.uploadLargeObjectChunk(chunk, objectID: objectID, index: 2, chunkCount: 3)
        #expect(try await api.largeObjectChunk(objectID: objectID, index: 2) == chunk)
        let envelopeID = UUID()
        _ = try await api.push([], largeObjects: [envelopeID: objectID])

        let requests = await transport.requests
        #expect(requests[0].httpMethod == "POST" && requests[0].url?.path() == "/v1/objects/\(objectID.uuidString.lowercased())/chunks/2")
        let upload = Self.json(requests[0])
        #expect(upload["chunkCount"] as? Int == 3 && upload["chunk"] as? String == chunk.base64EncodedString())
        #expect(requests[1].httpMethod == "GET" && requests[1].url?.path() == "/v1/objects/\(objectID.uuidString.lowercased())/chunks/2")
        let links = Self.json(requests[2])["largeObjects"] as? [[String: String]]
        #expect(links?.first?["envelopeID"]?.lowercased() == envelopeID.uuidString.lowercased())
        #expect(links?.first?["objectID"]?.lowercased() == objectID.uuidString.lowercased())
        // A push without one looks as it always did.
        _ = try await api.push([])
        #expect(Self.json(await transport.requests[3])["largeObjects"] == nil)
        #expect(Endpoint.uploadLargeObjectChunk(objectID: objectID, index: 0).rateLimitGroup == "sync")
    }

    @Test func readsStorageUsage() async throws {
        let transport = FakeTransport { _, _ in
            (200, #"{"usage":{"envelopes":150000,"bytes":402653184},"quota":{"envelopes":200000,"bytes":536870912},"reclaimable":{"envelopes":20,"bytes":4096}}"#, [:])
        }
        let api = client(transport, store: MemoryCredentialStore(session()))
        let usage = try await api.usage()
        #expect(usage.usage == StorageUsage.Amount(envelopes: 150_000, bytes: 402_653_184))
        #expect(usage.quota.bytes == 536_870_912 && usage.reclaimable.envelopes == 20)
        #expect(usage.fractionUsed == 0.75)
        let request = try #require(await transport.requests.first)
        #expect(request.httpMethod == "GET" && request.url?.path() == "/v1/sync/usage")
        #expect(Endpoint.usage.rateLimitGroup == "sync")
    }

    @Test func subscriptionRequiredIsItsOwnError() async throws {
        let transport = FakeTransport { _, _ in (402, #"{"error":"subscription_required"}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.subscriptionRequired) { try await api.heads() }
        #expect(await transport.requests.count == 1)
    }

    @Test func refusalsAreNotRetried() async throws {
        let transport = FakeTransport { _, _ in (422, #"{"error":"gap:0"}"#, [:]) }
        let api = client(transport, store: MemoryCredentialStore(session()))
        await #expect(throws: MindAPIError.server(status: 422, code: "gap:0")) { try await api.push([]) }
        #expect(await transport.requests.count == 1)
    }

    @Test func backoffGrowsWithJitterAndHasACeiling() {
        let policy = RetryPolicy(maxAttempts: 5, baseDelay: 0.5, maxDelay: 8)
        for _ in 0..<50 {
            #expect((0.25...0.5).contains(policy.delay(after: 1, retryAfter: nil)))
            #expect((0.5...1).contains(policy.delay(after: 2, retryAfter: nil)))
            #expect((4...8).contains(policy.delay(after: 9, retryAfter: nil)))
        }
        #expect(policy.delay(after: 1, retryAfter: 60) == 8)
    }

    @Test func storesAndFetchesTheRecoveryEnvelope() async throws {
        let envelope = try RecoveryEnvelope.seal(.generate(number: 1), to: .make(for: .generate(), accountID: accountID))
        let envelopeJSON = String(decoding: try JSONEncoder.mindAPI.encode(envelope), as: UTF8.self)
        let transport = FakeTransport { request, _ in
            request.httpMethod == "POST" ? (201, #"{"stored":1}"#, [:]) : (200, #"{"envelope":\#(envelopeJSON)}"#, [:])
        }
        let api = client(transport, store: MemoryCredentialStore(session()))

        try await api.store(envelope)
        let request = try #require(await transport.requests.first)
        #expect(request.url?.path() == "/v1/backup/recovery-envelope")
        let sent = try #require(Self.json(request)["envelope"] as? [String: Any])
        #expect(Set(sent.keys) == ["accountID", "epochNumber", "sealedBox", "encapsulatedKey", "certificate"])
        #expect(sent["epochNumber"] as? Int == 1)
        #expect(sent["sealedBox"] as? String == envelope.sealedBox.base64EncodedString())
        #expect(try await api.recoveryEnvelope() == envelope)

        let empty = FakeTransport { _, _ in (404, #"{"error":"no_recovery_envelope"}"#, [:]) }
        #expect(try await client(empty, store: MemoryCredentialStore(session())).recoveryEnvelope() == nil)
    }

    // MARK: Wire format

    @Test func decodesTheServersResponses() async throws {
        let identity = try DeviceIdentity.generate(deviceID: deviceID, preferSecureEnclave: false)
        let recovery = RecoverySecret.generate().hybridSigningKey
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: identity, recoverySigningKey: recovery, epoch: .generate(number: 1), details: nil)
        let entryJSON = String(decoding: try JSONEncoder.mindAPI.encode(genesis.entry), as: UTF8.self)
        let hash = genesis.entry.hash(accountID: accountID).base64EncodedString()
        let author = UUID()
        let transport = FakeTransport { request, _ in
            switch request.url!.path() {
            case "/v1/devices/list" where request.httpMethod == "GET":
                (200, #"{"entries":[\#(entryJSON)],"head":{"seq":1,"entryHash":"\#(hash)"}}"#, [:])
            case "/v1/devices/list":
                (201, #"{"head":{"seq":1,"entryHash":"\#(hash)"}}"#, [:])
            case "/v1/sync/pull":
                (200, #"{"envelopes":[{"header":{"envelopeID":"\#(UUID().uuidString.lowercased())","authorDeviceID":"\#(author.uuidString.lowercased())","deviceSeq":1,"prevEnvelopeHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","keyEpoch":1},"ciphertext":"AQID","signature":"AQID","serverSeq":7,"receivedDay":"2026-11-27"}],"cursor":7,"hasMore":false}"#, [:])
            case "/v1/entitlements":
                (200, #"{"active":true,"expiresAt":null}"#, [:])
            case "/v1/entitlements/transactions":
                (200, #"{"active":true,"expiresAt":1800000000000}"#, [:])
            default:
                (404, #"{"error":"not_found"}"#, [:])
            }
        }
        let api = client(transport, store: MemoryCredentialStore(session()))

        let page = try await api.deviceList()
        #expect(page.entries == [genesis.entry])
        #expect(page.head == genesis.list.head)
        #expect(try await api.append(genesis.entry) == genesis.list.head)
        let pull = try await api.pull(after: 0)
        #expect(pull.envelopes.first?.serverSeq == 7)
        #expect(pull.envelopes.first?.header.authorDeviceID == author)
        #expect(pull.cursor == 7)
        #expect(try await api.entitlements() == EntitlementStatus(active: true, expiresAt: nil))
        #expect(try await api.reportTransaction("jws.transaction", renewalInfo: "jws.renewal") == EntitlementStatus(active: true, expiresAt: Date(timeIntervalSince1970: 1_800_000_000)))
        let report = try #require(await transport.requests.first { $0.url?.path() == "/v1/entitlements/transactions" })
        #expect(Self.json(report) as? [String: String] == ["signedTransaction": "jws.transaction", "signedRenewalInfo": "jws.renewal"])

        // The append body is `{"entry": <entry>}` with a millisecond timestamp.
        let append = try #require(await transport.requests.first { $0.httpMethod == "POST" })
        let entry = try #require(Self.json(append)["entry"] as? [String: Any])
        #expect(entry["timestamp"] as? Int64 == Int64((genesis.entry.timestamp.timeIntervalSince1970 * 1000).rounded()))
        #expect(entry["action"] as? String == "genesis")
    }
}

/// A clock a test moves forward.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Date

    init(_ date: Date) {
        value = date
    }

    var date: Date {
        get { lock.withLock { value } }
        set { lock.withLock { value = newValue } }
    }
}

actor SleepLog {
    private(set) var values: [TimeInterval] = []
    func add(_ value: TimeInterval) { values.append(value) }
}
