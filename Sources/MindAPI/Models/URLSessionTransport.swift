// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The only networking in milliMind (SECURITY_DESIGN.md §12.2).
///
/// An ephemeral session: no cookies, cache or stored credentials. TLS 1.3,
/// no redirects, the sync service's certificate chain must lead to a pinned
/// root (§12.6, `ServerTrustCheck` on every request), and every request is
/// checked against the allowlist again here, whoever built it. A response
/// is read as it arrives and refused once it passes the call's size limit.
public final class URLSessionTransport: HTTPTransport {
    private let session: URLSession
    private let trustPolicy: ServerTrustPolicy

    public convenience init(timeout: TimeInterval = 20, trustPolicy: ServerTrustPolicy = .production) {
        self.init(timeout: timeout, trustPolicy: trustPolicy, protocolClasses: nil)
    }

    /// - Parameter protocolClasses: Tests only: stand-ins for the network.
    init(timeout: TimeInterval, trustPolicy: ServerTrustPolicy, protocolClasses: [AnyClass]?) {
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
        if let protocolClasses { configuration.protocolClasses = protocolClasses }
        self.session = URLSession(configuration: configuration, delegate: RedirectRefusal(), delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    public func send(_ request: URLRequest, maximumResponseSize: Int) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url, APIConfiguration.isAllowed(url) else {
            throw MindAPIError.disallowedHost
        }
        let check = ServerTrustCheck(policy: trustPolicy)
        let bytes: URLSession.AsyncBytes
        let response: URLResponse
        do {
            (bytes, response) = try await session.bytes(for: request, delegate: check)
        } catch {
            // Refusing the server cancels the request; say why instead.
            if check.refusedServer { throw MindAPIError.untrustedServerCertificate }
            throw error
        }
        guard let http = response as? HTTPURLResponse else {
            bytes.task.cancel()
            throw MindAPIError.invalidResponse
        }
        return (try await Self.read(bytes, expectedLength: http.expectedContentLength, limit: maximumResponseSize), http)
    }

    /// The body, up to `limit` bytes: a longer one (or one that says it will
    /// be) is cancelled and refused.
    static func read(_ bytes: URLSession.AsyncBytes, expectedLength: Int64, limit: Int) async throws -> Data {
        guard expectedLength <= Int64(limit) else {
            bytes.task.cancel()
            throw MindAPIError.responseTooLarge
        }
        var body: [UInt8] = []
        if expectedLength > 0 { body.reserveCapacity(Int(expectedLength)) }
        for try await byte in bytes {
            guard body.count < limit else {
                bytes.task.cancel()
                throw MindAPIError.responseTooLarge
            }
            body.append(byte)
        }
        return Data(body)
    }
}
