// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security
import Testing
@testable import MindAPI

/// Certificate pinning (SECURITY_DESIGN.md §12.6), with throwaway chains:
/// two test roots, and leaves for the sync service's host from each.
struct ServerTrustPolicyTests {
    static let host = "api.millimind.online"
    /// Inside the test leaves' validity.
    static let checkedAt = Date(timeIntervalSince1970: 1_798_761_600) // 2027-01-01
    static let pinnedRootKey = "DF9cjmYueWxteGTvuNYgMEQYt39TUeRrXsk+0F2mRA8="

    static func policy(enforcedUntil: Date = checkedAt.addingTimeInterval(86_400)) -> ServerTrustPolicy {
        ServerTrustPolicy(
            pinnedHosts: [host],
            pins: [CertificatePin(name: "Test Pinned Root", spkiSHA256: pinnedRootKey)],
            enforcedUntil: enforcedUntil
        )
    }

    /// A trust for `leaf` as the URL loading system builds it for `host`,
    /// with both test roots trusted as if installed on the device.
    static func trust(_ leaf: String, host: String = host, trustingTestRoots: Bool = true) throws -> SecTrust {
        let certificate = try CertificatePinTests.certificate("chains/\(leaf).der")
        var trust: SecTrust?
        #expect(SecTrustCreateWithCertificates(certificate, SecPolicyCreateSSL(true, host as CFString), &trust) == errSecSuccess)
        let result = try #require(trust)
        if trustingTestRoots {
            let roots = try ["pinned-root", "other-root"].map { try CertificatePinTests.certificate("chains/\($0).der") }
            SecTrustSetAnchorCertificates(result, roots as CFArray)
            SecTrustSetAnchorCertificatesOnly(result, true)
        }
        SecTrustSetNetworkFetchAllowed(result, false)
        SecTrustSetVerifyDate(result, checkedAt as CFDate)
        return result
    }

    @Test func aChainToAPinnedRootIsTrusted() throws {
        #expect(Self.policy().evaluate(try Self.trust("leaf-pinned"), host: Self.host, now: Self.checkedAt) == .trusted)
    }

    /// A valid chain, as far as the system is concerned, to a root that
    /// isn't pinned: refused, never passed back to the system.
    @Test func aValidChainToAnotherRootIsRefused() throws {
        #expect(Self.policy().evaluate(try Self.trust("leaf-other"), host: Self.host, now: Self.checkedAt) == .pinMismatch)
        // Host names are compared without case.
        #expect(Self.policy().evaluate(try Self.trust("leaf-other"), host: "API.millimind.online", now: Self.checkedAt) == .pinMismatch)
    }

    /// A root installed on the device isn't one of Cloudflare's authorities.
    @Test func productionRefusesALocallyTrustedRoot() throws {
        #expect(ServerTrustPolicy.production.evaluate(try Self.trust("leaf-pinned"), host: Self.host, now: Self.checkedAt) == .pinMismatch)
    }

    /// After the pins' expiry the system's evaluation alone decides.
    @Test func expiredPinsLeaveItToTheSystem() throws {
        let expired = Self.policy(enforcedUntil: Self.checkedAt)
        #expect(expired.evaluate(try Self.trust("leaf-other"), host: Self.host, now: Self.checkedAt) == .systemDefault)
        #expect(!expired.pinsApply(to: Self.host, now: Self.checkedAt))
        #expect(Self.policy().pinsApply(to: Self.host, now: Self.checkedAt))
    }

    @Test func otherHostsAreUnaffected() throws {
        #expect(Self.policy().evaluate(try Self.trust("leaf-elsewhere", host: "example.com"), host: "example.com", now: Self.checkedAt) == .systemDefault)
        #expect(!ServerTrustPolicy.production.pinsApply(to: "example.com"))
        #expect(ServerTrustPolicy.production.pinsApply(to: Self.host, now: Self.checkedAt))
    }

    /// A chain the system itself refuses fails the system's usual way.
    @Test func aChainTheSystemRefusesIsLeftToTheSystem() throws {
        let untrusted = try Self.trust("leaf-pinned", trustingTestRoots: false)
        #expect(Self.policy().evaluate(untrusted, host: Self.host, now: Self.checkedAt) == .systemDefault)
        // The wrong host for the certificate.
        let wrongHost = try Self.trust("leaf-pinned", host: "sync.example.com")
        #expect(Self.policy().evaluate(wrongHost, host: Self.host, now: Self.checkedAt) == .systemDefault)
    }

    // MARK: The real service (opt in: MINDCORE_NETWORK_TESTS=1)

    static let networkTests = ProcessInfo.processInfo.environment["MINDCORE_NETWORK_TESTS"] == "1"

    /// The live chain leads to a pinned root, through the real transport.
    @Test(.enabled(if: networkTests)) func theRealServiceIsTrusted() async throws {
        let transport = URLSessionTransport()
        let request = APIConfiguration.production.request(for: .heads)
        let (_, response) = try await transport.send(request)
        #expect(response.statusCode > 0)
    }

    /// The same request, pinned to a test root only, is refused with the
    /// distinct error: the task delegate sees the handshake.
    @Test(.enabled(if: networkTests)) func theRealServiceIsRefusedWithoutItsRoots() async throws {
        let transport = URLSessionTransport(trustPolicy: Self.policy(enforcedUntil: .distantFuture))
        let request = APIConfiguration.production.request(for: .heads)
        await #expect(throws: MindAPIError.untrustedServerCertificate) { _ = try await transport.send(request) }
    }
}
