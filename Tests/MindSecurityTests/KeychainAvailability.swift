// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
@testable import MindSecurity

/// Whether this test process can use the data protection keychain.
///
/// The data protection keychain needs a signed app, so under `swift test` (an
/// unsigned test bundle) a write fails with `errSecMissingEntitlement` and the
/// keychain suites skip themselves. `Scripts/test-keychain.sh` runs the same
/// tests hosted by `TestHost/KeychainTestHost`, an app signed locally on an iOS
/// Simulator, where they run.
enum KeychainAvailability {
    static let isAvailable: Bool = {
        let store = KeychainStore(service: "milliMind.tests.probe.\(UUID().uuidString)")
        do {
            try store.add(Data([1]), account: KeyAccount(rawValue: "probe"), tier: .background)
            try store.delete(account: KeyAccount(rawValue: "probe"))
            return true
        } catch {
            print("Keychain probe failed: \(error)")
            return false
        }
    }()
}
