// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
@testable import MindAPI

/// Answers requests from a script and records them.
actor FakeTransport: HTTPTransport {
    typealias Reply = (status: Int, body: String, headers: [String: String])
    typealias Handler = @Sendable (URLRequest, Int) async throws -> Reply

    private(set) var requests: [URLRequest] = []
    private let handler: Handler

    init(_ handler: @escaping Handler) {
        self.handler = handler
    }

    /// Refuses a reply over the size limit, as `URLSessionTransport` does.
    nonisolated func send(_ request: URLRequest, maximumResponseSize: Int) async throws -> (Data, HTTPURLResponse) {
        let index = await record(request)
        let reply = try await handler(request, index)
        guard reply.body.utf8.count <= maximumResponseSize else { throw MindAPIError.responseTooLarge }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: reply.headers)!
        return (Data(reply.body.utf8), response)
    }

    private func record(_ request: URLRequest) -> Int {
        requests.append(request)
        return requests.count - 1
    }

    func paths() -> [String] {
        requests.map { $0.url!.path() }
    }
}
