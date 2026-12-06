// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// One pinned certificate authority root (SECURITY_DESIGN.md §12.6).
public struct CertificatePin: Sendable, Hashable {
    /// The root's common name.
    public let name: String
    /// SHA-256 of the root's DER SubjectPublicKeyInfo, base64.
    public let spkiSHA256: String

    public init(name: String, spkiSHA256: String) {
        self.name = name
        self.spkiSHA256 = spkiSHA256
    }
}
