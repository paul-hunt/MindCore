// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing
@testable import MindAPI

struct APIConfigurationTests {
    @Test func rejectsNonHTTPS() {
        #expect(throws: MindAPIError.disallowedHost) {
            try APIConfiguration(baseURL: URL(string: "http://api.millimind.online")!)
        }
    }

    @Test func rejectsUnknownHost() {
        #expect(throws: MindAPIError.disallowedHost) {
            try APIConfiguration(baseURL: URL(string: "https://example.com")!)
        }
    }

    @Test func buildsPullRequest() throws {
        let config = try APIConfiguration(baseURL: URL(string: "https://api.millimind.online")!)
        let request = config.request(for: .pull(after: 42, limit: 100))
        #expect(request.httpMethod == "GET")
        #expect(request.url?.absoluteString == "https://api.millimind.online/v1/sync/pull?after=42&limit=100")
    }
}
