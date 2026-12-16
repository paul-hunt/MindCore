# MindCore

The open-source security core of milliMind, a private, local-first thought journal for iPhone, iPad, and Mac.

These modules hold everything that decides whether your journal stays private: encryption, key handling, sync integrity, and the network client. They are published so that anyone can check that milliMind does what it claims. The design is described in [SECURITY_DESIGN.md](SECURITY_DESIGN.md).

| Module | Responsibility |
|---|---|
| `MindCrypto` | Key epochs, HKDF domain separation, AES-GCM envelope sealing, size padding, X-Wing HPKE and hybrid signatures |
| `MindSecurity` | Keychain tiers and access rules (background vs. strict), app-lock key enforcement |
| `MindSync` | Envelope and device-list formats, hash-chain verification, checkpoints |
| `MindAPI` | The only networking code in milliMind; HTTPS to an allowlisted sync host |

## Security properties (design goals)

- Journal content is encrypted on-device; the server never receives keys or plaintext.
- The server stores only opaque envelopes: record types, IDs, and timestamps are inside the ciphertext, and sizes are padded to buckets.
- Devices, not the server, decide which devices belong to an account (signed, hash-chained device list). Pairing requires a QR-code scan.
- Key rotation always generates fresh random keys; a revoked device cannot read anything written after rotation.
- Withheld, replayed, reordered, or forged records are detectable.
- Built for a post-quantum world: every key locked to a public key (key envelopes, the recovery envelope, backups) uses hybrid X-Wing (ML-KEM-768 + X25519) HPKE, and the device list, recovery certificate, compaction records and backups carry hybrid ECDSA P-256 + ML-DSA-65 signatures that devices verify in full.

See [SECURITY_DESIGN.md](SECURITY_DESIGN.md) for the full design, what the server can and cannot see, where each guarantee is enforced, and its stated limitations. [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) lists what must stay true and the tests that check it, and [SECURITY_TEST_PLAN.md](SECURITY_TEST_PLAN.md) how it is tested.

Before changing anything security-related, read [SECURITY_REVIEW_GUIDE.md](SECURITY_REVIEW_GUIDE.md). Coding agents included.

## Boundary rules

MindCore must be publishable on its own at any time. `Scripts/check-boundary.sh` enforces this and must pass in CI:

1. No third-party package dependencies; Apple frameworks only.
2. No imports of milliMind's closed-source modules. Closed modules depend on MindCore, never the reverse.
3. Only `MindAPI` may use networking APIs, and only `URLSessionTransport` makes requests, through the certificate-pinning check.
4. Nothing reads a URL's contents (`Data(contentsOf:)` and the like) except `Data(contentsOfLocalFile:)`, which refuses anything but a file URL.
5. Every Swift file starts with `// SPDX-License-Identifier: Apache-2.0`.

Source layout inside each module: `Models/` (types and namespaces that do work), `Enums/` (value enums and constants), `Extensions/` (extensions on framework types). One type per file.

## Building and testing

```sh
swift build
swift test
Scripts/test-keychain.sh
Scripts/check-boundary.sh
Scripts/check-pins.sh     # before a release: the certificate pins' expiry
Scripts/check-security-docs.sh   # every test the security documents name exists
```

`swift test` skips MindSecurity's keychain suites: the data protection keychain only works for a signed app, and a package's test bundle isn't one. `Scripts/test-keychain.sh` runs the same tests (`Tests/MindSecurityTests`) hosted by `TestHost/KeychainTestHost`, an empty iOS app signed locally, on a Simulator it creates for the run and deletes afterwards. No Apple developer account or team is needed. The Simulator doesn't enforce keychain access control, so the one test that checks a strict-tier item refuses to open without authentication is skipped there; it runs only on a device with a passcode.

Requires Xcode 26 or later. Minimum OS versions are iOS 26 and macOS 26, for CryptoKit's post-quantum X-Wing and ML-DSA.

## Status

Pre-release scaffolding. The cryptographic design has **not** yet been independently audited. Do not rely on it for real data until it has been.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
