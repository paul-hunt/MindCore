// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The certificate authorities the sync service's TLS chain must lead to
/// (SECURITY_DESIGN.md §12.6).
///
/// `api.millimind.online` sits behind Cloudflare, whose edge certificates
/// come from Let's Encrypt, Google Trust Services or SSL.com, with backups
/// from Sectigo. Cloudflare may switch among them at any time, so every
/// root those four use for TLS is pinned, with the roots that cross-sign
/// them. Never pin an intermediate or a leaf: those change with every
/// renewal.
///
/// Each pin is the SHA-256 of the root's DER SubjectPublicKeyInfo, base64,
/// the same value as
/// `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.
/// Each was computed from the certificate the authority publishes and
/// checked against macOS's system roots (except Let's Encrypt's Root YE and
/// Root YR, not yet in Apple's store). The certificates are in
/// `Tests/MindAPITests/Fixtures/roots`, and `CertificatePinTests` checks
/// every pin against them.
public enum CertificatePins {
    /// Pins are enforced until this moment; after it, the app trusts the
    /// system's evaluation alone, so a build nobody updates can never be
    /// cut off from sync for good by a change of authority.
    ///
    /// Set it about 13 months after each release. `Scripts/check-pins.sh`
    /// (run by the app's release script) fails when it is less than 180
    /// days away. 2028-01-01 00:00 UTC, set for the December 2026 releases.
    public static let enforcedUntil = Date(timeIntervalSince1970: 1_830_297_600)

    /// The pinned roots, by authority. Source: the authority's own
    /// repository (letsencrypt.org/certificates, pki.goog/repository,
    /// ssl.com/repository) or, for Sectigo, crt.sh (which Sectigo runs).
    public static let cloudflareAuthorities: [CertificatePin] = [
        // Let's Encrypt (letsencrypt.org/certificates).
        CertificatePin(name: "ISRG Root X1", spkiSHA256: "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M="),
        CertificatePin(name: "ISRG Root X2", spkiSHA256: "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI="),
        CertificatePin(name: "ISRG Root YE", spkiSHA256: "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w="),
        CertificatePin(name: "ISRG Root YR", spkiSHA256: "fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88="),
        // Google Trust Services (pki.goog/repository), and GlobalSign Root
        // CA, which cross-signs the GTS roots.
        CertificatePin(name: "GTS Root R1", spkiSHA256: "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc="),
        CertificatePin(name: "GTS Root R2", spkiSHA256: "Vfd95BwDeSQo+NUYxVEEIlvkOlWY2SalKK1lPhzOx78="),
        CertificatePin(name: "GTS Root R3", spkiSHA256: "QXnt2YHvdHR3tJYmQIr0Paosp6t/nggsEGD4QJZ3Q0g="),
        CertificatePin(name: "GTS Root R4", spkiSHA256: "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c="),
        CertificatePin(name: "GlobalSign Root CA", spkiSHA256: "K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q="),
        // SSL.com (ssl.com/repository): the 2022 TLS roots Cloudflare's
        // issuing CAs chain to, the EV roots that cross-sign them, and the
        // older RSA and ECC roots.
        CertificatePin(name: "SSL.com TLS RSA Root CA 2022", spkiSHA256: "K89VOmb1cJAN3TK6bf4ezAbJGC1mLcG2Dh97dnwr3VQ="),
        CertificatePin(name: "SSL.com TLS ECC Root CA 2022", spkiSHA256: "G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE="),
        CertificatePin(name: "SSL.com Root Certification Authority RSA", spkiSHA256: "0cRTd+vc1hjNFlHcLgLCHXUeWqn80bNDH/bs9qMTSPo="),
        CertificatePin(name: "SSL.com Root Certification Authority ECC", spkiSHA256: "oyD01TTXvpfBro3QSZc1vIlcMjrdLTiL/M9mLCPX+Zo="),
        CertificatePin(name: "SSL.com EV Root Certification Authority RSA R2", spkiSHA256: "fNZ8JI9p2D/C+bsB3LH3rWejY9BGBDeW0JhMOiMfa7A="),
        CertificatePin(name: "SSL.com EV Root Certification Authority ECC", spkiSHA256: "NIdnza073SiyuN1TUa7DDGjOxc1p0nbfOCfbxPWAZGQ="),
        // Sectigo (crt.sh; AAA Certificate Services from ssl.com/repository):
        // the server-authentication roots, USERTrust and COMODO, and AAA
        // Certificate Services, which cross-signs USERTrust.
        CertificatePin(name: "USERTrust RSA Certification Authority", spkiSHA256: "x4QzPSC810K5/cMjb05Qm4k3Bw5zBn4lTdO/nEW/Td4="),
        CertificatePin(name: "USERTrust ECC Certification Authority", spkiSHA256: "ICGRfpgmOUXIWcQ/HXPLQTkFPEFPoDyjvH7ohhQpjzs="),
        CertificatePin(name: "Sectigo Public Server Authentication Root R46", spkiSHA256: "Douxi77vs4G+Ib/BogbTFymEYq0QSFXwSgVCaZcI09Q="),
        CertificatePin(name: "Sectigo Public Server Authentication Root E46", spkiSHA256: "sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE="),
        CertificatePin(name: "AAA Certificate Services", spkiSHA256: "vRU+17BDT2iGsXvOi76E7TQMcTLXAqj0+jGPdW7L1vM="),
        CertificatePin(name: "COMODO RSA Certification Authority", spkiSHA256: "grX4Ta9HpZx6tSHkmCrvpApTQGo67CYDnvprLg5yRME="),
        CertificatePin(name: "COMODO ECC Certification Authority", spkiSHA256: "58qRu/uxh4gFezqAcERupSkRYBlBAvfcw7mEjGPLnNU="),
    ]
}
