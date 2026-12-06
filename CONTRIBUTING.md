# Contributing

- All contributions are licensed under the Apache License 2.0 (see LICENSE, section 5).
- Every new Swift file must start with the SPDX header used throughout the package.
- Run `swift test`, `Scripts/test-keychain.sh` (MindSecurity's keychain tests on an iOS Simulator; needs Xcode and an iOS 26 or later Simulator runtime, no Apple developer team) and `Scripts/check-boundary.sh` before submitting.
- Changes to wire formats (`KeyDomain` labels, `EnvelopeHeader` encoding, `DeviceListAction` raw values) need a version bump and a migration plan; shipped values are never changed or reused.
