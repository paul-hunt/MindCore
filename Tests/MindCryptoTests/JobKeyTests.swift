// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

struct JobKeyTests {
    @Test func everyDeviceHoldingTheEpochNamesAJobTheSameWay() {
        let epoch = KeyEpoch.generate(number: 2)
        let copy = KeyEpoch(number: 2, rootKey: epoch.rootKey)
        let key = JobKey.derive("reflection|weekly|2026-W48|abc|3", epoch: epoch)
        #expect(key.count == JobKey.byteCount)
        #expect(key == JobKey.derive("reflection|weekly|2026-W48|abc|3", epoch: copy))
    }

    @Test func differentJobsAndEpochsGetUnrelatedKeys() throws {
        let epoch = KeyEpoch.generate(number: 1)
        let identity = "reflection|daily|2026-11-28|abc|3"
        let key = JobKey.derive(identity, epoch: epoch)
        #expect(key != JobKey.derive("reflection|daily|2026-11-29|abc|3", epoch: epoch))
        #expect(key != JobKey.derive(identity, epoch: KeyEpoch.generate(number: 1)))
        // Not a plain hash of the identity, and not under another domain's key.
        #expect(key != Data(SHA256.hash(data: Data(identity.utf8))))
        let otherDomain = HMAC<SHA256>.authenticationCode(for: Data("milliMind.v1.job|\(identity)".utf8), using: try epoch.key(for: .journalRecords))
        #expect(key != Data(otherDomain))
    }
}
