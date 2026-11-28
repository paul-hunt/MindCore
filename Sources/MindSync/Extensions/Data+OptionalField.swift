// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

extension Data {
    /// Appends a presence byte (0 or 1), then the value when present, so an
    /// absent field can never be confused with an empty one.
    mutating func appendOptional<T>(_ value: T?, _ write: (inout Data, T) -> Void) {
        if let value {
            append(1)
            write(&self, value)
        } else {
            append(0)
        }
    }
}
