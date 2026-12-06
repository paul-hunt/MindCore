// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The only networking in milliMind (SECURITY_DESIGN.md §12.2).
///
/// An ephemeral session: no cookies, cache or stored credentials. TLS 1.3,
/// no redirects, the sync service's certificate chain must lead to a pinned
/// root (§12.6, `ServerTrustCheck` on every request), and every request is
/// checked against the allowlist again here, whoever built it.
public final class URLSessionTransport: HTTPTransport {
    private let session: URLSession
    private let trustPolicy: ServerTrustPolicy

    public init(timeout: TimeInterval = 20, trustPolicy: ServerTrustPolicy = .production) {
        self.trustPolicy = trustPolicy
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv13
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout * 3
        configuration.waitsForConnectivity = false
        self.session = URLSession(configuration: configuration, delegate: RedirectRefusal(), delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url, APIConfiguration.isAllowed(url) else {
            throw MindAPIError.disallowedHost
        }
        let check = ServerTrustCheck(policy: trustPolicy)
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request, delegate: check)
        } catch {
            // Refusing the server cancels the request; say why instead.
            if check.refusedServer { throw MindAPIError.untrustedServerCertificate }
            throw error
        }
        guard let http = response as? HTTPURLResponse else {
            throw MindAPIError.invalidResponse
        }
        return (data, http)
    }
}
