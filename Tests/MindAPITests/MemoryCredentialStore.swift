// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
@testable import MindAPI

final class MemoryCredentialStore: APICredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: APISession?

    init(_ session: APISession? = nil) {
        stored = session
    }

    var session: APISession? {
        lock.withLock { stored }
    }

    func load() throws -> APISession? { lock.withLock { stored } }
    func save(_ session: APISession) throws { lock.withLock { stored = session } }
    func clear() throws { lock.withLock { stored = nil } }
}
