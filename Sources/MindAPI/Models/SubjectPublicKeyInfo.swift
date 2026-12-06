// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Security

/// Reads a certificate's SubjectPublicKeyInfo, the value certificate pins
/// hash (SECURITY_DESIGN.md §12.6).
///
/// A minimal DER walk over the X.509 structure: Certificate ▸
/// TBSCertificate ▸ [0] version, serial, signature algorithm, issuer,
/// validity, subject, subjectPublicKeyInfo. The SPKI is returned as its
/// exact DER bytes, so the hash matches OpenSSL's for any key type.
enum SubjectPublicKeyInfo {
    /// SHA-256 of the certificate's DER SubjectPublicKeyInfo, base64, or nil
    /// when the certificate can't be read.
    static func sha256(of certificate: SecCertificate) -> String? {
        sha256(ofCertificateDER: SecCertificateCopyData(certificate) as Data)
    }

    static func sha256(ofCertificateDER certificate: Data) -> String? {
        guard let spki = encoded(in: certificate) else { return nil }
        return Data(SHA256.hash(data: spki)).base64EncodedString()
    }

    /// The DER SubjectPublicKeyInfo of a DER X.509 certificate.
    static func encoded(in certificate: Data) -> Data? {
        let bytes = [UInt8](certificate)
        guard let outer = element(at: 0, in: bytes), outer.tag == 0x30,
              let tbs = element(at: outer.contentStart, in: bytes), tbs.tag == 0x30, tbs.end <= outer.end
        else { return nil }
        var offset = tbs.contentStart
        // [0] EXPLICIT version, when present.
        if let version = element(at: offset, in: bytes), version.tag == 0xA0 {
            offset = version.end
        }
        // serialNumber, signature, issuer, validity, subject.
        for expected: UInt8 in [0x02, 0x30, 0x30, 0x30, 0x30] {
            guard let field = element(at: offset, in: bytes), field.tag == expected, field.end <= tbs.end else { return nil }
            offset = field.end
        }
        guard let spki = element(at: offset, in: bytes), spki.tag == 0x30, spki.end <= tbs.end else { return nil }
        return Data(bytes[offset..<spki.end])
    }

    private struct Element {
        let tag: UInt8
        let contentStart: Int
        let end: Int
    }

    /// The DER element at `offset`: single-byte tags, definite lengths of up
    /// to four bytes, all within `bytes`.
    private static func element(at offset: Int, in bytes: [UInt8]) -> Element? {
        guard offset >= 0, offset + 2 <= bytes.count else { return nil }
        let tag = bytes[offset]
        guard tag & 0x1F != 0x1F else { return nil }
        let first = Int(bytes[offset + 1])
        var length = 0
        var header = 2
        if first < 0x80 {
            length = first
        } else {
            let count = first & 0x7F
            guard (1...4).contains(count), offset + 2 + count <= bytes.count else { return nil }
            for index in 0..<count {
                length = length << 8 | Int(bytes[offset + 2 + index])
            }
            header += count
        }
        let contentStart = offset + header
        guard length <= bytes.count - contentStart else { return nil }
        return Element(tag: tag, contentStart: contentStart, end: contentStart + length)
    }
}
