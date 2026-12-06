// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security
import Testing
@testable import MindAPI

/// The pinned roots themselves (SECURITY_DESIGN.md §12.6): every pin is the
/// key of a real root, so a typo can't ship.
struct CertificatePinTests {
    static func fixture(_ path: String) throws -> Data {
        let url = try #require(Bundle.module.resourceURL).appending(path: "Fixtures/\(path)")
        return try Data(contentsOf: url)
    }

    static func certificate(_ path: String) throws -> SecCertificate {
        try #require(SecCertificateCreateWithData(nil, try fixture(path) as CFData))
    }

    /// The roots as their authorities publish them, keyed by SPKI hash.
    static func publishedRoots() throws -> [String: SecCertificate] {
        let directory = try #require(Bundle.module.resourceURL).appending(path: "Fixtures/roots")
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "der" }
        var roots: [String: SecCertificate] = [:]
        for file in files {
            let certificate = try #require(SecCertificateCreateWithData(nil, try Data(contentsOf: file) as CFData))
            roots[try #require(SubjectPublicKeyInfo.sha256(of: certificate))] = certificate
        }
        return roots
    }

    @Test func theHashMatchesOpenSSLs() throws {
        // openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
        #expect(SubjectPublicKeyInfo.sha256(of: try Self.certificate("chains/pinned-root.der")) == "DF9cjmYueWxteGTvuNYgMEQYt39TUeRrXsk+0F2mRA8=")
        #expect(SubjectPublicKeyInfo.sha256(of: try Self.certificate("roots/isrg-root-x1.der")) == "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=")
    }

    @Test func malformedCertificatesHaveNoKey() throws {
        let der = try Self.fixture("roots/gts-root-r4.der")
        #expect(SubjectPublicKeyInfo.encoded(in: Data()) == nil)
        #expect(SubjectPublicKeyInfo.encoded(in: der.prefix(40)) == nil)
        #expect(SubjectPublicKeyInfo.encoded(in: Data([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF])) == nil)
        #expect(SubjectPublicKeyInfo.encoded(in: Data(repeating: 0x30, count: 64)) == nil)
    }

    /// Each pin is the key of the root it names, as published by its
    /// authority, and every published root in the fixtures is pinned.
    @Test func everyPinIsAPublishedRoot() throws {
        let roots = try Self.publishedRoots()
        let pins = CertificatePins.cloudflareAuthorities
        #expect(pins.count == 22)
        #expect(Set(pins.map(\.spkiSHA256)).count == pins.count)
        #expect(Set(roots.keys) == Set(pins.map(\.spkiSHA256)))
        for pin in pins {
            let root = try #require(roots[pin.spkiSHA256], "\(pin.name) isn't a published root")
            let name = SecCertificateCopySubjectSummary(root) as String?
            // Let's Encrypt's generation Y roots are named "Root YE" and "Root YR".
            #expect(name == pin.name || "ISRG \(name ?? "")" == pin.name, "\(pin.name) is \(name ?? "unnamed")")
        }
    }

    #if os(macOS)
    /// Roots Apple's trust store doesn't carry yet: pinned ahead of time.
    static let awaitingApple: Set<String> = ["ISRG Root YE", "ISRG Root YR"]

    /// Every other pin is a root this Mac's system trust store has.
    @Test func pinnedRootsAreSystemRoots() throws {
        var anchors: CFArray?
        #expect(SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess)
        let system = Set(((anchors as? [SecCertificate]) ?? []).compactMap(SubjectPublicKeyInfo.sha256(of:)))
        for pin in CertificatePins.cloudflareAuthorities where !Self.awaitingApple.contains(pin.name) {
            #expect(system.contains(pin.spkiSHA256), "\(pin.name) isn't in the system trust store")
        }
    }
    #endif

    /// Pins expire, so a build nobody updates can't be cut off for good;
    /// `Scripts/check-pins.sh` stops a release with less than 180 days left.
    @Test func productionPinsTheSyncServiceUntilTheirExpiry() {
        #expect(CertificatePins.enforcedUntil > Date(timeIntervalSince1970: 1_796_515_200)) // 2026-12-06
        #expect(ServerTrustPolicy.production.enforcedUntil == CertificatePins.enforcedUntil)
        #expect(ServerTrustPolicy.production.pinnedHosts == APIConfiguration.allowedHosts)
    }
}
