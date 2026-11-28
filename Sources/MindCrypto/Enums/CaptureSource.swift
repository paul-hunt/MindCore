// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// How a quick capture was made. Raw values match the journal's entry sources.
public enum CaptureSource: String, Codable, Sendable, CaseIterable {
    case typed
    case transcribed
}
