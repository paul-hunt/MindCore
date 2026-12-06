// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing
@testable import MindAPI

/// The job-lease calls (SECURITY_DESIGN.md §11): what goes to the server, and
/// how its three answers read.
struct JobLeaseClientTests {
    let base = MindAPIClientTests()
    let key = Data((0..<32).map { UInt8($0) })

    func client(_ transport: FakeTransport) throws -> MindAPIClient {
        let store = MemoryCredentialStore()
        try store.save(base.session())
        return base.client(transport, store: store)
    }

    @Test func aClaimSendsOnlyTheOpaqueKeyAndLeaseLength() async throws {
        let leaseID = UUID()
        let transport = FakeTransport { _, _ in
            (200, #"{"lease":{"leaseID":"\#(leaseID.uuidString)","fencingToken":7,"expiresAt":1800000300000}}"#, [:])
        }
        let api = try client(transport)

        let claim = try await api.claimJob(key: key, leaseSeconds: 300)
        #expect(claim == .granted(JobLease(leaseID: leaseID, fencingToken: 7, expiresAt: Date(timeIntervalSince1970: 1_800_000_300))))
        let request = try #require(await transport.requests.first)
        #expect(request.url?.path() == "/v1/jobs/claim")
        let body = MindAPIClientTests.json(request)
        #expect(Set(body.keys) == ["jobKey", "leaseSeconds"])
        #expect(body["jobKey"] as? String == key.base64EncodedString())
        #expect(body["leaseSeconds"] as? Int == 300)
    }

    @Test func heldAndCompletedJobsReadAsSuch() async throws {
        let transport = FakeTransport { _, index in
            index == 0 ? (200, #"{"heldUntil":1800000060000}"#, [:]) : (200, #"{"completed":{"fencingToken":4,"completedAt":1799999000000}}"#, [:])
        }
        let api = try client(transport)
        #expect(try await api.claimJob(key: key) == .held(until: Date(timeIntervalSince1970: 1_800_000_060)))
        #expect(try await api.claimJob(key: key, reopenAfter: 4) == .completed(fencingToken: 4, at: Date(timeIntervalSince1970: 1_799_999_000)))
        let reopen = MindAPIClientTests.json(try #require(await transport.requests.last))
        #expect(reopen["reopenAfterToken"] as? Int == 4)
    }

    /// Security review 2026-12, finding 6 (sweep): a fencing token above
    /// what a device stores is an invalid reply, not a number to keep.
    @Test func aFencingTokenOutOfRangeIsAnInvalidResponse() async throws {
        let tooLarge = UInt64(Int64.max) + 1
        let transport = FakeTransport { _, index in
            index == 0
                ? (200, #"{"lease":{"leaseID":"\#(UUID().uuidString)","fencingToken":\#(tooLarge),"expiresAt":1800000300000}}"#, [:])
                : (200, #"{"completed":{"fencingToken":\#(tooLarge),"completedAt":1799999000000}}"#, [:])
        }
        let api = try client(transport)
        await #expect(throws: MindAPIError.invalidResponse) { try await api.claimJob(key: key) }
        await #expect(throws: MindAPIError.invalidResponse) { try await api.claimJob(key: key) }
    }

    @Test func completingALostLeaseSaysSo() async throws {
        let lease = JobLease(leaseID: UUID(), fencingToken: 3, expiresAt: .now)
        let transport = FakeTransport { request, _ in
            request.url!.path().hasSuffix("/complete") ? (409, #"{"error":"lease_lost"}"#, [:]) : (204, "", [:])
        }
        let api = try client(transport)
        await #expect(throws: MindAPIError.server(status: 409, code: "lease_lost")) { try await api.completeJob(lease) }
        try await api.releaseJob(lease)
        let paths = await transport.paths()
        #expect(paths == ["/v1/jobs/\(lease.leaseID.uuidString.lowercased())/complete", "/v1/jobs/\(lease.leaseID.uuidString.lowercased())/release"])
        let body = MindAPIClientTests.json(try #require(await transport.requests.last))
        #expect(body["fencingToken"] as? Int == 3)
    }

    @Test func jobCallsAreRetriedAfterALostReply() async throws {
        let transport = FakeTransport { _, index in
            index == 0 ? (503, #"{"error":"unavailable"}"#, [:]) : (200, #"{"heldUntil":1800000060000}"#, [:])
        }
        let api = try client(transport)
        _ = try await api.claimJob(key: key)
        let requests = await transport.requests
        #expect(requests.count == 2)
        #expect(MindAPIClientTests.header(requests[0], "Idempotency-Key") == MindAPIClientTests.header(requests[1], "Idempotency-Key"))
        for endpoint in [Endpoint.claimJob, .completeJob(id: UUID()), .releaseJob(id: UUID())] {
            #expect(endpoint.isRetrySafe)
        }
    }
}
