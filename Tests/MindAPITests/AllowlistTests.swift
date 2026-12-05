// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing
@testable import MindAPI

/// Only the allowlisted host can be reached (SECURITY_DESIGN.md §12.1).
struct AllowlistTests {
    @Test(arguments: [
        "http://api.millimind.online",
        "https://api.millimind.online:8443",
        "https://user:pass@api.millimind.online",
        "https://millimind.online",
        "https://evil.api.millimind.online",
        "https://api.millimind.online.evil.example",
        "https://example.com",
    ])
    func refusesAnythingElse(_ text: String) {
        #expect(!APIConfiguration.isAllowed(URL(string: text)!))
        #expect(throws: MindAPIError.disallowedHost) { try APIConfiguration(baseURL: URL(string: text)!) }
    }

    @Test func acceptsTheService() {
        #expect(APIConfiguration.isAllowed(URL(string: "https://api.millimind.online")!))
        #expect(APIConfiguration.isAllowed(URL(string: "https://API.milliMind.online/v1/sync/pull")!))
    }

    /// The transport checks again, whoever built the request; nothing is sent.
    @Test func theTransportRefusesOtherHosts() async {
        let transport = URLSessionTransport()
        await #expect(throws: MindAPIError.disallowedHost) {
            _ = try await transport.send(URLRequest(url: URL(string: "https://example.com/v1/sync/pull")!))
        }
    }

    @Test func redirectsAreRefused() async {
        let refusal = RedirectRefusal()
        let response = HTTPURLResponse(url: URL(string: "https://api.millimind.online/v1/sync/pull")!, statusCode: 302, httpVersion: nil, headerFields: nil)!
        let session = URLSession(configuration: .ephemeral)
        let task = session.dataTask(with: URL(string: "https://api.millimind.online")!)
        let next = await refusal.urlSession(session, task: task, willPerformHTTPRedirection: response, newRequest: URLRequest(url: URL(string: "https://example.com")!))
        #expect(next == nil)
        session.invalidateAndCancel()
    }

    /// Every call the client can make goes to the service, at its endpoint's path.
    @Test func everyCallGoesToTheService() async throws {
        let transport = FakeTransport { _, _ in (500, "{}", [:]) }
        let session = APISession(accountID: UUID(), accessToken: "a", accessTokenExpiresAt: .distantFuture, refreshToken: "r")
        let api = MindAPIClient(credentials: MemoryCredentialStore(session), transport: transport, retry: RetryPolicy(maxAttempts: 1, baseDelay: 0, maxDelay: 0))
        let id = UUID()
        _ = try? await api.deviceList()
        _ = try? await api.createPairingRequest()
        _ = try? await api.pairingMessages(requestID: id)
        _ = try? await api.postPairingMessage(Data([1]), requestID: id)
        _ = try? await api.closePairingRequest(requestID: id)
        _ = try? await api.keyEnvelopes()
        _ = try? await api.post([])
        _ = try? await api.push([])
        _ = try? await api.pull(after: 0)
        _ = try? await api.heads()
        _ = try? await api.compaction()
        _ = try? await api.usage()
        _ = try? await api.entitlements()
        _ = try? await api.deleteAccount()
        _ = try? await api.signIn(identityToken: "t", rawNonce: "n", deviceID: UUID())
        _ = try? await api.signOut()

        let requests = await transport.requests
        #expect(requests.count == 16)
        for request in requests {
            let url = try #require(request.url)
            #expect(APIConfiguration.isAllowed(url))
            #expect(url.path().hasPrefix("/v1/"))
        }
    }
}
