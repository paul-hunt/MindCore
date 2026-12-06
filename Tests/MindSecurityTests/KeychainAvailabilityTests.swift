// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing

/// `swift test` has no keychain, so the keychain suites skip themselves there.
/// `Scripts/test-keychain.sh` sets `MINDCORE_REQUIRE_KEYCHAIN`, so in the test
/// host a missing keychain fails the run instead of skipping every suite.
struct KeychainAvailabilityTests {
    @Test func theKeychainIsThereWhenRequired() {
        let required = ProcessInfo.processInfo.environment["MINDCORE_REQUIRE_KEYCHAIN"] == "1"
        #expect(!required || KeychainAvailability.isAvailable, "MINDCORE_REQUIRE_KEYCHAIN is set but the data protection keychain is unavailable")
    }
}
