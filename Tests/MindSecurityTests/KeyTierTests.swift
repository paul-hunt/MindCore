// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security
import Testing
@testable import MindSecurity

struct KeyTierTests {
    @Test func randomBytesAreRandom() throws {
        let a = try KeychainStore.randomBytes(count: 32)
        let b = try KeychainStore.randomBytes(count: 32)
        #expect(a.count == 32)
        #expect(a != b)
    }

    @Test func strictTierIsNotAvailableToBackgroundWork() {
        #expect(KeyTier.strict.requiresUserPresence)
        #expect(!KeyTier.strict.isAvailableToBackgroundWork)
        #expect(KeyTier.background.isAvailableToBackgroundWork)
    }

    @Test func baseAttributesNeverSync() {
        let attributes = KeychainQuery.baseAttributes(account: "a")
        #expect(attributes[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(attributes[kSecAttrSynchronizable as String] as? Bool == false)
    }
}
