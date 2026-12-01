// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
@testable import MindCrypto
import Testing

struct SessionSpaceKeyTests {
    let text = Data("Talk about sleep and the late meetings.".utf8)

    @Test func sealedRecordsOpenOnlyForTheirOwnRecord() throws {
        let key = SessionSpaceKey.generate()
        let id = UUID()
        let sealed = try key.seal(text, recordID: id)
        #expect(try key.open(sealed, recordID: id) == text)
        #expect(sealed.range(of: Data("sleep".utf8)) == nil)
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(sealed, recordID: UUID()) }
    }

    @Test func anotherKeyCannotOpenIt() throws {
        let id = UUID()
        let sealed = try SessionSpaceKey.generate().seal(text, recordID: id)
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionSpaceKey.generate().open(sealed, recordID: id) }
    }

    @Test func tamperingIsDetected() throws {
        let key = SessionSpaceKey.generate()
        let id = UUID()
        var sealed = try key.seal(text, recordID: id)
        sealed[sealed.count - 1] ^= 0x01
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(sealed, recordID: id) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(Data([2]) + sealed.dropFirst(), recordID: id) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(Data(), recordID: id) }
    }

    @Test func storedMaterialRoundTrips() throws {
        let key = SessionSpaceKey.generate()
        let id = UUID()
        let sealed = try key.seal(text, recordID: id)
        let restored = try SessionSpaceKey(material: key.material)
        #expect(try restored.open(sealed, recordID: id) == text)
        #expect(throws: MindCryptoError.invalidStoredKey) { try SessionSpaceKey(material: Data(count: 16)) }
    }
}
