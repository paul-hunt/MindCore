// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security

/// Certificate pinning for the sync service (SECURITY_DESIGN.md §12.6).
///
/// On top of the system's own TLS evaluation, a connection to a pinned host
/// is trusted only when the evaluated chain includes one of the pinned root
/// public keys. That stops a mis-issued certificate, or a root installed on
/// the device (a configuration profile, a "VPN" app), from standing in for
/// the sync service. It can't stop the real server or Cloudflare, and the
/// end-to-end encryption doesn't depend on it.
///
/// Pins stop applying at `enforcedUntil`, after which the system's
/// evaluation alone decides, so an old build is never cut off for good.
public struct ServerTrustPolicy: Sendable {
    /// What to do with a server's certificate chain.
    public enum Decision: Sendable, Equatable {
        /// Not pinned (another host, or past `enforcedUntil`), or the system
        /// refused the chain itself: leave it to the system's usual handling.
        case systemDefault
        /// The system trusts the chain, and it leads to a pinned root.
        case trusted
        /// The system trusts the chain, but no certificate in it has a
        /// pinned key. Refuse the connection.
        case pinMismatch
    }

    /// Hosts whose chains must lead to a pinned root, lowercased.
    public let pinnedHosts: Set<String>
    /// SPKI SHA-256 values, base64.
    public let pins: Set<String>
    /// When pins stop applying.
    public let enforcedUntil: Date

    public init(pinnedHosts: Set<String>, pins: [CertificatePin], enforcedUntil: Date) {
        self.pinnedHosts = Set(pinnedHosts.map { $0.lowercased() })
        self.pins = Set(pins.map(\.spkiSHA256))
        self.enforcedUntil = enforcedUntil
    }

    /// The sync service, pinned to the authorities Cloudflare uses.
    public static let production = ServerTrustPolicy(
        pinnedHosts: APIConfiguration.allowedHosts,
        pins: CertificatePins.cloudflareAuthorities,
        enforcedUntil: CertificatePins.enforcedUntil
    )

    /// Whether pins apply to `host` at `now`.
    public func pinsApply(to host: String, now: Date = .now) -> Bool {
        now < enforcedUntil && pinnedHosts.contains(host.lowercased())
    }

    /// Decides on a server trust the URL loading system offered for `host`
    /// (its policy already names the host). Evaluates it with the system's
    /// rules first; a chain the system refuses is left to the system, so it
    /// fails the way it always would.
    public func evaluate(_ trust: SecTrust, host: String, now: Date = .now) -> Decision {
        guard pinsApply(to: host, now: now) else { return .systemDefault }
        guard SecTrustEvaluateWithError(trust, nil) else { return .systemDefault }
        let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? []
        let pinned = chain.contains { certificate in
            SubjectPublicKeyInfo.sha256(of: certificate).map(pins.contains) ?? false
        }
        return pinned ? .trusted : .pinMismatch
    }
}
