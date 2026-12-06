// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// Sends one request. `URLSessionTransport` in the app; a fake in tests.
public protocol HTTPTransport: Sendable {
    /// Sends `request`. A response body longer than `maximumResponseSize`
    /// bytes is refused with `MindAPIError.responseTooLarge`, without being
    /// held whole (SECURITY_DESIGN.md §12.2).
    func send(_ request: URLRequest, maximumResponseSize: Int) async throws -> (Data, HTTPURLResponse)
}

extension HTTPTransport {
    /// Sends `request`, refusing a response over `Endpoint.defaultMaximumResponseSize`.
    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try await send(request, maximumResponseSize: Endpoint.defaultMaximumResponseSize)
    }
}
