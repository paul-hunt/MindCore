// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import SwiftUI

/// An empty app that hosts MindSecurity's tests on an iOS Simulator.
///
/// The data protection keychain only works for a signed app, so a package's
/// own test bundle gets `errSecMissingEntitlement`. Hosted by this app (signed
/// locally, no team needed), the keychain tests run instead of being skipped.
/// See `Scripts/test-keychain.sh`.
@main
struct KeychainTestHostApp: App {
    var body: some Scene {
        WindowGroup {
            Text(verbatim: "MindCore keychain test host")
        }
    }
}
