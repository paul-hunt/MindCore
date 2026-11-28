// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Where `MindAPIClient` keeps the session between launches.
public protocol APICredentialStore: Sendable {
    func load() throws -> APISession?
    func save(_ session: APISession) throws
    func clear() throws
}
