// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security

/// Applies `ServerTrustPolicy` to one request's TLS handshake
/// (SECURITY_DESIGN.md §12.6), and remembers whether it refused the server,
/// so the transport can report that rather than a cancelled request.
///
/// A task delegate: the session delegate (`RedirectRefusal`) doesn't handle
/// authentication challenges, so server trust challenges come here.
final class ServerTrustCheck: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let policy: ServerTrustPolicy
    private let lock = NSLock()
    private var refused = false

    init(policy: ServerTrustPolicy) {
        self.policy = policy
    }

    /// Whether the server's chain didn't lead to a pinned root.
    var refusedServer: Bool {
        lock.withLock { refused }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = space.serverTrust else {
            return (.performDefaultHandling, nil)
        }
        switch policy.evaluate(trust, host: space.host) {
        case .systemDefault:
            return (.performDefaultHandling, nil)
        case .trusted:
            return (.useCredential, URLCredential(trust: trust))
        case .pinMismatch:
            lock.withLock { refused = true }
            return (.cancelAuthenticationChallenge, nil)
        }
    }
}
