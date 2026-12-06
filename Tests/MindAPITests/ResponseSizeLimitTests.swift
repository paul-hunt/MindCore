// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing
@testable import MindAPI

/// Stands in for the network: answers every request with `StubbedServer.body`,
/// in pieces, saying `StubbedServer.declaredLength` as its length if set.
final class StubbedServer: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var body = Data()
    nonisolated(unsafe) static var declaredLength: Int?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var headers = ["Content-Type": "application/json"]
        if let length = Self.declaredLength { headers["Content-Length"] = String(length) }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        var offset = 0
        while offset < Self.body.count {
            let end = min(offset + 64 * 1024, Self.body.count)
            client?.urlProtocol(self, didLoad: Self.body.subdata(in: offset..<end))
            offset = end
        }
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// Security review finding 14: `URLSessionTransport` used to hold any
/// response whole, however long. Now a body over the call's limit is
/// refused, whether its length is declared or only seen as it arrives.
@Suite(.serialized)
struct ResponseSizeLimitTests {
    let transport = URLSessionTransport(timeout: 20, trustPolicy: .production, protocolClasses: [StubbedServer.self])
    let request = URLRequest(url: URL(string: "https://api.millimind.online/v1/sync/heads")!)

    @Test func aBodyWithinTheLimitIsRead() async throws {
        StubbedServer.body = Data(repeating: 0x41, count: 300_000)
        StubbedServer.declaredLength = nil
        let (data, response) = try await transport.send(request, maximumResponseSize: 300_000)
        #expect(data == StubbedServer.body)
        #expect(response.statusCode == 200)
    }

    @Test func aLongerBodyIsRefused() async throws {
        StubbedServer.body = Data(repeating: 0x41, count: 300_001)
        StubbedServer.declaredLength = nil
        await #expect(throws: MindAPIError.responseTooLarge) { _ = try await transport.send(request, maximumResponseSize: 300_000) }
    }

    @Test func aDeclaredLengthOverTheLimitIsRefusedAtOnce() async throws {
        StubbedServer.body = Data(repeating: 0x41, count: 10)
        StubbedServer.declaredLength = 1 << 30
        await #expect(throws: MindAPIError.responseTooLarge) { _ = try await transport.send(request, maximumResponseSize: 1 << 20) }
        StubbedServer.declaredLength = nil
    }
}
