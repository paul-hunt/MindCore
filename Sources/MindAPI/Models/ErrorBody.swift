// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// `{"error": "<code>"}`, the body of every error response.
struct ErrorBody: Decodable {
    let error: String
}
