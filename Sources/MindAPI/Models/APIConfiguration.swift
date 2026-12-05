// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The single sync server the client may contact (SECURITY_DESIGN.md §12.1).
///
/// MindAPI is the only module allowed to perform networking, and it only
/// builds requests for hosts on `allowedHosts` over HTTPS.
public struct APIConfiguration: Sendable, Hashable {
    /// Hosts the client may contact.
    public static let allowedHosts: Set<String> = ["api.millimind.online"]

    public let baseURL: URL

    /// The production service.
    public static let production = try! APIConfiguration(baseURL: URL(string: "https://api.millimind.online")!)

    public init(baseURL: URL) throws {
        guard Self.isAllowed(baseURL) else {
            throw MindAPIError.disallowedHost
        }
        self.baseURL = baseURL
    }

    /// HTTPS, default port, no credentials, and a host on the allowlist.
    public static func isAllowed(_ url: URL) -> Bool {
        guard url.scheme == "https",
              url.port == nil || url.port == 443,
              url.user() == nil, url.password() == nil,
              let host = url.host()
        else {
            return false
        }
        return allowedHosts.contains(host.lowercased())
    }

    /// Builds the request for an endpoint. Bodies and auth headers are added by the caller.
    public func request(for endpoint: Endpoint) -> URLRequest {
        var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)!
        components.path = endpoint.path
        components.queryItems = endpoint.queryItems.isEmpty ? nil : endpoint.queryItems
        var request = URLRequest(url: components.url!)
        request.httpMethod = endpoint.method.rawValue
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return request
    }
}
