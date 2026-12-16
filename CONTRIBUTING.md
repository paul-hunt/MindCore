# Contributing

- All contributions are licensed under the Apache License 2.0 (see LICENSE, section 5).
- Every new Swift file must start with the SPDX header used throughout the package.
- Read [SECURITY_REVIEW_GUIDE.md](SECURITY_REVIEW_GUIDE.md) before changing anything in `Sources/`. A change must keep every invariant in [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) true; one that can't is a design change, to be discussed first.
- Run `swift test`, `Scripts/test-keychain.sh` (MindSecurity's keychain tests on an iOS Simulator; needs Xcode and an iOS 26 or later Simulator runtime, no Apple developer team), `Scripts/check-boundary.sh` and `Scripts/check-security-docs.sh` before submitting.
- Changes to wire formats (`KeyDomain` labels, `EnvelopeHeader` encoding, `DeviceListAction` raw values) need a version bump and a migration plan; shipped values are never changed or reused.
