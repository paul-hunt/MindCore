#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The milliMind Authors
#
# Enforces MindCore's open-source boundary (SECURITY_DESIGN.md, Modules). Run in CI and before release.
#   1. No third-party package dependencies.
#   2. Only Apple frameworks and MindCore's own modules are imported.
#   3. Only MindAPI may use networking APIs.
#   4. Every Swift file carries the SPDX licence header.
set -eu
cd "$(dirname "$0")/.."
fail=0

if grep -nE '\.package\(' Package.swift; then
    echo "error: MindCore must not depend on external packages." >&2
    fail=1
fi

allowed='^(Foundation|CryptoKit|Security|LocalAuthentication|os|Testing|PackageDescription|MindCrypto|MindSecurity|MindSync|MindAPI)$'
for f in $(find Sources Tests -name '*.swift'); do
    for m in $(sed -nE 's/^[[:space:]]*(@testable[[:space:]]+)?import[[:space:]]+([A-Za-z_]+).*/\2/p' "$f"); do
        if ! echo "$m" | grep -qE "$allowed"; then
            echo "error: $f imports '$m', which is not on the allowlist." >&2
            fail=1
        fi
    done
    if ! head -1 "$f" | grep -q 'SPDX-License-Identifier: Apache-2.0'; then
        echo "error: $f is missing the SPDX licence header." >&2
        fail=1
    fi
done

if grep -rnE 'URLSession|NWConnection|import Network|CFStream|getaddrinfo|socket\(' Sources --include='*.swift' | grep -v '^Sources/MindAPI/'; then
    echo "error: networking is only allowed in Sources/MindAPI." >&2
    fail=1
fi

[ "$fail" -eq 0 ] && echo "MindCore boundary check passed."
exit "$fail"
