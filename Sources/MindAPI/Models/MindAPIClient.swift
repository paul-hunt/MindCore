// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import MindSync

/// The sync service client (SECURITY_DESIGN.md §12): the only code in milliMind that
/// talks to a server.
///
/// - **Tokens.** Each call carries the access token, renewed a minute before
///   it expires. A 401 renews it once and retries. Renewals are shared, so
///   concurrent calls never spend the same refresh token twice (the server
///   treats that as theft and ends the session).
/// - **Session ends.** When the server refuses the refresh token, or says
///   this device was removed, the stored session is deleted and calls throw
///   `.sessionEnded` until the person signs in again.
/// - **Retries.** Calls that are safe to repeat (`Endpoint.isRetrySafe`) are
///   retried after network failures, 5xx and 429, with jittered backoff.
///   Every POST carries an `Idempotency-Key` that stays the same across its
///   retries.
/// - **Rate limits and quotas.** A 429 whose `Retry-After` is longer than
///   the retry ceiling isn't retried: it throws `.rateLimited`, and calls in
///   the same group (`Endpoint.rateLimitGroup`) fail at once, without the
///   network, until then. A full account throws `.storageFull` (never
///   retried).
/// - **Allowlist.** Requests are built only from `Endpoint` against
///   `APIConfiguration`, and the transport checks the host again.
public actor MindAPIClient {
    /// Renew the access token this long before it expires.
    static let refreshMargin: TimeInterval = 60

    public nonisolated let configuration: APIConfiguration
    private let credentials: any APICredentialStore
    private let transport: any HTTPTransport
    private let retry: RetryPolicy
    private let now: @Sendable () -> Date

    private var session: APISession?
    private var hasLoaded = false
    private var renewal: Task<APISession, any Error>?
    /// Rate-limit groups the server asked to wait, and until when.
    private var pausedUntil: [String: Date] = [:]
    /// How long to wait after a 429 that didn't say.
    static let defaultRateLimitPause: TimeInterval = 60
    /// The longest wait taken from a `Retry-After` (the server's windows are 10 minutes).
    static let maxRateLimitPause: TimeInterval = 15 * 60

    public init(
        configuration: APIConfiguration = .production,
        credentials: any APICredentialStore,
        transport: any HTTPTransport = URLSessionTransport(),
        retry: RetryPolicy = .standard,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.configuration = configuration
        self.credentials = credentials
        self.transport = transport
        self.retry = retry
        self.now = now
    }

    // MARK: - Session

    /// The signed-in account, if any.
    public func accountID() throws -> UUID? {
        try currentSession()?.accountID
    }

    /// Exchanges a Sign in with Apple identity token for a session.
    ///
    /// - Parameters:
    ///   - identityToken: the credential's `identityToken`, as UTF-8 text.
    ///   - rawNonce: the nonce whose SHA-256 (hex) went in the Apple request.
    ///     The server checks it and accepts it only once.
    ///   - deviceID: this install's device ID; the session is bound to it.
    /// - Returns: the account ID.
    @discardableResult
    public func signIn(identityToken: String, rawNonce: String, deviceID: UUID) async throws -> UUID {
        let body = try JSONEncoder.mindAPI.encode([
            "identityToken": identityToken,
            "nonce": rawNonce,
            "deviceID": deviceID.uuidString.lowercased(),
        ])
        let (data, response) = try await send(.appleExchange, body: body, authorized: false)
        let tokens = try decode(TokenResponse.self, from: data)
        guard let accountID = tokens.accountID else { throw MindAPIError.invalidResponse }
        let session = makeSession(accountID: accountID, tokens: tokens, response: response)
        try credentials.save(session)
        renewal?.cancel()
        renewal = nil
        self.session = session
        hasLoaded = true
        return accountID
    }

    /// Signs out: forgets the session on this device at once, then asks the
    /// server to revoke the session's refresh tokens (its whole family), so
    /// a copy of one can't be used. Tried once: offline, they simply expire.
    /// An access token already issued lasts until it expires (15 minutes).
    public func signOut() async throws {
        let refreshToken = (try? currentSession())?.refreshToken
        renewal?.cancel()
        renewal = nil
        session = nil
        hasLoaded = true
        try credentials.clear()
        guard let refreshToken else { return }
        let body = try JSONEncoder.mindAPI.encode(["refreshToken": refreshToken])
        _ = try? await send(.signOut, body: body, authorized: false)
    }

    /// Deletes the sync account and everything the service holds for it
    /// (the device list, envelopes, key envelopes, the recovery envelope,
    /// every device's sessions), then forgets the session here. A retry
    /// after a lost reply finds it already gone, which counts as done.
    ///
    /// - Parameter appleAuthorizationCode: a fresh Sign in with Apple
    ///   authorization code (`ASAuthorizationAppleIDCredential
    ///   .authorizationCode`, as UTF-8 text). With it, the service also
    ///   revokes milliMind's Sign in with Apple authorization once the
    ///   account is gone; it keeps neither the code nor Apple's tokens.
    /// - Returns: how revocation went, or nil if the service didn't say
    ///   (an older server, or the account was already gone).
    @discardableResult
    public func deleteAccount(appleAuthorizationCode: String? = nil) async throws -> AppleAuthorizationRevocation? {
        let body = try appleAuthorizationCode.map { try JSONEncoder.mindAPI.encode(["appleAuthorizationCode": $0]) }
        let data: Data
        do {
            (data, _) = try await send(.deleteAccount, body: body, authorized: true)
        } catch MindAPIError.sessionEnded(reason: "account_deleted") {
            return nil
        }
        try endSession()
        let reply = try? JSONDecoder.mindAPI.decode([String: String].self, from: data)
        return reply?["appleAuthorization"].flatMap(AppleAuthorizationRevocation.init(rawValue:))
    }

    // MARK: - Device list

    public func deviceList(after seq: UInt64 = 0) async throws -> DeviceListPage {
        try await call(.deviceList(after: seq))
    }

    /// Appends a signed entry; returns the new head. Sending the same entry
    /// again is accepted.
    public func append(_ entry: DeviceListEntry) async throws -> DeviceListHead {
        try await call(.appendDeviceListEntry, body: ["entry": entry], key: "head")
    }

    // MARK: - Pairing relay

    public func createPairingRequest() async throws -> PairingTicket {
        try await call(.createPairingRequest)
    }

    /// The other device's messages after `index`.
    public func pairingMessages(requestID: UUID, after index: Int = 0) async throws -> [RelayedPairingMessage] {
        try await call(.pairingMessages(requestID: requestID, after: index), key: "messages")
    }

    /// Posts `PairingChannel` ciphertext; returns its index.
    @discardableResult
    public func postPairingMessage(_ message: Data, requestID: UUID) async throws -> Int {
        try await call(.postPairingMessage(requestID: requestID), body: ["message": message], key: "index")
    }

    public func closePairingRequest(requestID: UUID) async throws {
        _ = try await send(.closePairingRequest(requestID: requestID), body: nil, authorized: true)
    }

    // MARK: - Key envelopes

    /// Epoch keys wrapped to this device. Check each against the epoch
    /// commitments in the verified device list before using it.
    public func keyEnvelopes() async throws -> [KeyEnvelope] {
        try await call(.keyEnvelopes, key: "envelopes")
    }

    public func post(_ envelopes: [KeyEnvelope]) async throws {
        let _: Int = try await call(.postKeyEnvelopes, body: ["envelopes": envelopes], key: "stored")
    }

    /// Earlier epochs locked under newer ones, one per rotation (SECURITY_DESIGN.md §2.4).
    /// Check every epoch inside against the verified device list.
    public func keyHistory() async throws -> [KeyHistoryEnvelope] {
        try await call(.keyHistory, key: "history")
    }

    public func post(_ history: KeyHistoryEnvelope) async throws {
        let _: Int = try await call(.postKeyHistory, body: ["history": history], key: "stored")
    }

    // MARK: - Recovery envelope

    /// Stores the current epoch's keys wrapped under the recovery secret.
    /// Only a device in the account's list may; storing it again is fine.
    public func store(_ envelope: RecoveryEnvelope) async throws {
        let _: Int = try await call(.storeRecoveryEnvelope, body: ["envelope": envelope], key: "stored")
    }

    /// The account's recovery envelope, for a device recovering with the
    /// 24 words; `nil` if none was ever stored. Needs a subscription.
    public func recoveryEnvelope() async throws -> RecoveryEnvelope? {
        do {
            return try await call(.recoveryEnvelope, key: "envelope")
        } catch MindAPIError.server(status: 404, _) {
            return nil
        }
    }

    // MARK: - Sync

    /// Pushes one batch, all or nothing. Pushing it again returns the same
    /// `serverSeq`s.
    ///
    /// - Parameter largeObjects: for an envelope holding a large-object
    ///   pointer, the object its chunks were uploaded as, by envelope ID
    ///   (SECURITY_DESIGN.md §7.7). The server ties the object to the
    ///   envelope, so it goes when the envelope does; it refuses the push
    ///   with `409 large_object_missing` if any chunk isn't there.
    public func push(_ envelopes: [SyncEnvelope], largeObjects: [UUID: UUID] = [:]) async throws -> [AcceptedEnvelope] {
        guard !largeObjects.isEmpty else {
            return try await call(.push, body: ["envelopes": envelopes], key: "accepted")
        }
        let links = largeObjects.sorted { $0.key.uuidString < $1.key.uuidString }.map { LargeObjectLink(envelopeID: $0.key, objectID: $0.value) }
        let (data, _) = try await send(.push, body: try JSONEncoder.mindAPI.encode(PushBody(envelopes: envelopes, largeObjects: links)), authorized: true)
        return try unwrap([AcceptedEnvelope].self, key: "accepted", from: data)
    }

    /// Uploads one sealed chunk of a large object, before the envelope
    /// pointing to it is pushed. The first chunk reserves the whole object
    /// against the account's storage (`.storageFull` if there's no room).
    /// Sending the same chunk again is fine until the object is attached.
    public func uploadLargeObjectChunk(_ chunk: Data, objectID: UUID, index: Int, chunkCount: Int) async throws {
        let body = try JSONEncoder.mindAPI.encode(LargeObjectChunkUpload(chunkCount: chunkCount, chunk: chunk))
        _ = try await send(.uploadLargeObjectChunk(objectID: objectID, index: index), body: body, authorized: true)
    }

    /// One sealed chunk of a large object attached to an envelope. Throws
    /// `.server(status: 404, …)` if the server doesn't have it.
    public func largeObjectChunk(objectID: UUID, index: Int) async throws -> Data {
        try await call(.largeObjectChunk(objectID: objectID, index: index), key: "chunk")
    }

    /// Envelopes after `cursor`, at most `limit` (SECURITY_DESIGN.md §12.2).
    /// A page longer than `Endpoint.maximumResponseSize` is asked for again
    /// with fewer envelopes. The page is checked before it is returned: no
    /// more envelopes than asked for, each with a `serverSeq` above the
    /// last, all after `cursor`; the page's cursor at the last of them; and
    /// `hasMore` only on a page that moves on. Otherwise
    /// `MindAPIError.invalidResponse`, so a caller looping while `hasMore`
    /// always moves forward.
    public func pull(after cursor: UInt64, limit: Int = 200) async throws -> PullPage {
        var limit = max(limit, 1)
        while true {
            do {
                let page: PullPage = try await call(.pull(after: cursor, limit: limit))
                guard Self.isWellFormed(page, after: cursor, limit: limit) else { throw MindAPIError.invalidResponse }
                return page
            } catch MindAPIError.responseTooLarge where limit > 1 {
                limit = max(limit / 8, 1)
            }
        }
    }

    static func isWellFormed(_ page: PullPage, after cursor: UInt64, limit: Int) -> Bool {
        guard page.envelopes.count <= limit else { return false }
        var last = cursor
        for envelope in page.envelopes {
            guard let serverSeq = envelope.serverSeq, serverSeq > last else { return false }
            last = serverSeq
        }
        if page.envelopes.isEmpty { return !page.hasMore }
        return page.cursor == last
    }

    public func heads() async throws -> [AuthorHead] {
        try await call(.heads, key: "heads")
    }

    /// Asks the server to delete the envelopes a compaction covers
    /// (SECURITY_DESIGN.md §7.6). The server checks the signature and the anchors against
    /// what it holds; sending the same record again is fine.
    public func compact(_ record: CompactionRecord) async throws -> CompactionResult {
        try await call(.postCompaction, body: ["compaction": record], key: "result")
    }

    /// The newest compaction, if the account has had one. Check it with
    /// `CompactionRecord.isValid(in:)` before using its anchors.
    public func compaction() async throws -> CompactionRecord? {
        do {
            return try await call(.compaction, key: "compaction")
        } catch MindAPIError.server(status: 404, _) {
            return nil
        }
    }

    /// How much of the account's storage quota it uses, and how much a
    /// compaction would free now (SECURITY_DESIGN.md §12.5). Counts only.
    public func usage() async throws -> StorageUsage {
        try await call(.usage)
    }

    // MARK: - Inference jobs

    /// Asks for the lease on a job, named by its `JobKey`. Claiming a job
    /// this device already holds renews the lease.
    ///
    /// - Parameters:
    ///   - leaseSeconds: how long to hold it; the server keeps it within
    ///     30 seconds and 15 minutes.
    ///   - token: for a job reported completed whose result never arrived,
    ///     that completion's token. The server grants a new lease only if it
    ///     is still the job's last token.
    public func claimJob(key: Data, leaseSeconds: Int = 300, reopenAfter token: UInt64? = nil) async throws -> JobClaim {
        let body = JobClaimRequest(jobKey: key, leaseSeconds: max(leaseSeconds, 0), reopenAfterToken: token)
        let (data, _) = try await send(.claimJob, body: try JSONEncoder.mindAPI.encode(body), authorized: true)
        return try decode(JobClaim.self, from: data)
    }

    /// Marks the job done, before its result is published. Throws
    /// `.server(status: 409, code: "lease_lost")` if another device took the
    /// job since (the lease expired): then the result must not be published.
    public func completeJob(_ lease: JobLease) async throws {
        _ = try await send(.completeJob(id: lease.leaseID), body: try JSONEncoder.mindAPI.encode(["fencingToken": lease.fencingToken]), authorized: true)
    }

    /// Gives the lease up, so another device may take the job at once.
    public func releaseJob(_ lease: JobLease) async throws {
        _ = try await send(.releaseJob(id: lease.leaseID), body: try JSONEncoder.mindAPI.encode(["fencingToken": lease.fencingToken]), authorized: true)
    }

    public func entitlements() async throws -> EntitlementStatus {
        try await call(.entitlements)
    }

    /// Sends the App Store's signed transaction, and its renewal info when
    /// there is some, so the server can check the subscription with Apple's
    /// signature rather than trusting the app. Links the subscription to
    /// this account.
    public func reportTransaction(_ signedTransaction: String, renewalInfo signedRenewalInfo: String?) async throws -> EntitlementStatus {
        var body = ["signedTransaction": signedTransaction]
        body["signedRenewalInfo"] = signedRenewalInfo
        let (data, _) = try await send(.reportTransaction, body: try JSONEncoder.mindAPI.encode(body), authorized: true)
        return try decode(EntitlementStatus.self, from: data)
    }

    // MARK: - Calls

    private func call<Response: Decodable>(_ endpoint: Endpoint) async throws -> Response {
        let (data, _) = try await send(endpoint, body: nil, authorized: true)
        return try decode(Response.self, from: data)
    }

    /// A call whose response is `{ key: Response }`.
    private func call<Response: Decodable>(_ endpoint: Endpoint, key: String) async throws -> Response {
        let (data, _) = try await send(endpoint, body: nil, authorized: true)
        return try unwrap(Response.self, key: key, from: data)
    }

    /// A call with a `{ name: value }` body whose response is `{ key: Response }`.
    private func call<Body: Encodable, Response: Decodable>(_ endpoint: Endpoint, body: [String: Body], key: String) async throws -> Response {
        let (data, _) = try await send(endpoint, body: try JSONEncoder.mindAPI.encode(body), authorized: true)
        return try unwrap(Response.self, key: key, from: data)
    }

    /// Sends a call, with its token, renewals and retries.
    private func send(_ endpoint: Endpoint, body: Data?, authorized: Bool) async throws -> (Data, HTTPURLResponse) {
        // One key for every attempt of this call, so a retry is recognised.
        let idempotencyKey = endpoint.method == .post ? UUID().uuidString.lowercased() : nil
        // The server asked calls like this one to wait (sign-out never waits).
        if endpoint != .signOut, let until = pausedUntil[endpoint.rateLimitGroup] {
            let remaining = until.timeIntervalSince(now())
            if remaining > 0 { throw MindAPIError.rateLimited(retryAfter: remaining.rounded(.up)) }
            pausedUntil[endpoint.rateLimitGroup] = nil
        }
        var attempt = 0
        var renewedAfterRefusal = false

        while true {
            try Task.checkCancellation()
            attempt += 1
            var request = configuration.request(for: endpoint)
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            if let body {
                request.httpBody = body
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            }
            if let idempotencyKey {
                request.setValue(idempotencyKey, forHTTPHeaderField: "Idempotency-Key")
            }
            var accessToken: String?
            if authorized {
                let token = try await validAccessToken()
                accessToken = token
                request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            }

            let data: Data
            let response: HTTPURLResponse
            do {
                (data, response) = try await transport.send(request, maximumResponseSize: endpoint.maximumResponseSize)
            } catch let error as URLError {
                switch error.code {
                case .notConnectedToInternet, .dataNotAllowed, .internationalRoamingOff:
                    throw MindAPIError.offline
                case .cancelled:
                    throw CancellationError()
                default:
                    guard endpoint.isRetrySafe, attempt < retry.maxAttempts else { throw MindAPIError.network }
                    try await retry.sleep(retry.delay(after: attempt, retryAfter: nil))
                    continue
                }
            }

            let status = response.statusCode
            if (200..<300).contains(status) {
                return (data, response)
            }
            let code = (try? JSONDecoder.mindAPI.decode(ErrorBody.self, from: data))?.error ?? "http_\(status)"
            switch status {
            case 401 where authorized:
                // Removed from the list, or the account was deleted (here or
                // on another device): renewing can't help.
                if code == "device_revoked" || code == "account_deleted" {
                    try endSession()
                    throw MindAPIError.sessionEnded(reason: code)
                }
                guard !renewedAfterRefusal, let accessToken else {
                    throw MindAPIError.server(status: status, code: code)
                }
                // The token may have expired in flight, or the clock is off: renew once.
                renewedAfterRefusal = true
                _ = try await renewedSession(replacing: accessToken)
                attempt -= 1
            case 402:
                throw MindAPIError.subscriptionRequired
            case 507 where code == "storage_full":
                throw MindAPIError.storageFull
            case 429:
                // A short wait is retried like a 5xx; a longer one is passed
                // on, and calls in its group wait until it's over.
                let retryAfter = Self.retryAfter(response)
                if endpoint.isRetrySafe, attempt < retry.maxAttempts, (retryAfter ?? 0) <= retry.maxDelay {
                    try await retry.sleep(retry.delay(after: attempt, retryAfter: retryAfter))
                    continue
                }
                // Other 429s are caps, not windows (too many open pairing requests).
                guard code == "rate_limited" else { throw MindAPIError.server(status: status, code: code) }
                let pause = min(max(retryAfter ?? Self.defaultRateLimitPause, 1), Self.maxRateLimitPause)
                pausedUntil[endpoint.rateLimitGroup] = now().addingTimeInterval(pause)
                throw MindAPIError.rateLimited(retryAfter: retryAfter.map { min(max($0, 0), Self.maxRateLimitPause) })
            case 500...599:
                guard endpoint.isRetrySafe, attempt < retry.maxAttempts, status != 501 else {
                    throw MindAPIError.server(status: status, code: code)
                }
                try await retry.sleep(retry.delay(after: attempt, retryAfter: Self.retryAfter(response)))
            default:
                throw MindAPIError.server(status: status, code: code)
            }
        }
    }

    // MARK: - Tokens

    private func currentSession() throws -> APISession? {
        if !hasLoaded {
            session = try credentials.load()
            hasLoaded = true
        }
        return session
    }

    private func validAccessToken() async throws -> String {
        guard let session = try currentSession() else { throw MindAPIError.notSignedIn }
        if session.accessTokenExpiresAt.timeIntervalSince(now()) > Self.refreshMargin {
            return session.accessToken
        }
        return try await renewedSession(replacing: session.accessToken).accessToken
    }

    /// A session newer than the one holding `accessToken`, renewing it if no
    /// other call has already. Concurrent callers share one renewal.
    private func renewedSession(replacing accessToken: String) async throws -> APISession {
        guard let current = try currentSession() else { throw MindAPIError.notSignedIn }
        if current.accessToken != accessToken, current.accessTokenExpiresAt.timeIntervalSince(now()) > Self.refreshMargin {
            return current
        }
        if let renewal {
            return try await renewal.value
        }
        let task = Task { try await self.renew(current) }
        renewal = task
        defer {
            if renewal == task { renewal = nil }
        }
        return try await task.value
    }

    private func renew(_ old: APISession) async throws -> APISession {
        let body = try JSONEncoder.mindAPI.encode(["refreshToken": old.refreshToken])
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await send(.refresh, body: body, authorized: false)
        } catch MindAPIError.server(let status, let code) where status == 401 {
            if session?.refreshToken == old.refreshToken { try endSession() }
            throw MindAPIError.sessionEnded(reason: code)
        }
        // Signed out, or signed in again, while this was in flight.
        guard session?.refreshToken == old.refreshToken else { throw MindAPIError.notSignedIn }
        let renewed = makeSession(accountID: old.accountID, tokens: try decode(TokenResponse.self, from: data), response: response)
        try credentials.save(renewed)
        session = renewed
        return renewed
    }

    private func endSession() throws {
        session = nil
        hasLoaded = true
        try credentials.clear()
    }

    /// The expiry by this device's clock: the token's lifetime, measured from
    /// the server's `Date`, added to now. A device clock that is off can't make
    /// every call renew, or keep an expired token.
    private func makeSession(accountID: UUID, tokens: TokenResponse, response: HTTPURLResponse) -> APISession {
        var expiresAt = tokens.accessTokenExpiresAt
        if let dateHeader = response.value(forHTTPHeaderField: "Date"), let serverNow = Self.httpDate(dateHeader) {
            let lifetime = min(max(tokens.accessTokenExpiresAt.timeIntervalSince(serverNow), 0), 15 * 60)
            expiresAt = now().addingTimeInterval(lifetime)
        }
        return APISession(accountID: accountID, accessToken: tokens.accessToken, accessTokenExpiresAt: expiresAt, refreshToken: tokens.refreshToken)
    }

    // MARK: - Helpers

    private func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder.mindAPI.decode(type, from: data)
        } catch {
            throw MindAPIError.invalidResponse
        }
    }

    private func unwrap<T: Decodable>(_ type: T.Type, key: String, from data: Data) throws -> T {
        guard let value = try decode([String: T].self, from: data)[key] else { throw MindAPIError.invalidResponse }
        return value
    }

    /// The server's `Retry-After` in seconds. `nil` (as if absent) for
    /// anything but a finite, non-negative number: `nan`, `inf` or `-1`
    /// would otherwise reach `Task.sleep` or a date.
    static func retryAfter(_ response: HTTPURLResponse) -> TimeInterval? {
        guard let seconds = response.value(forHTTPHeaderField: "Retry-After").flatMap(TimeInterval.init),
              seconds.isFinite, seconds >= 0
        else { return nil }
        return seconds
    }

    static func httpDate(_ text: String) -> Date? {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "GMT")
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return formatter.date(from: text)
    }
}
