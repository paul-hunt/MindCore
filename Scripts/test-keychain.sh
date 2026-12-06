#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The milliMind Authors
#
# Runs MindSecurity's tests with a real keychain (SECURITY_DESIGN.md, "Checking
# this document"). `swift test` can't use the data protection keychain, so the
# keychain suites skip there; this script hosts the same tests in
# TestHost/KeychainTestHost, an empty app signed locally ("Sign to Run
# Locally": no Apple developer team or provisioning profile), on an iOS
# Simulator it creates for the run and deletes afterwards.
#
# Needs Xcode 26 or later with an iOS 26 or later Simulator runtime.
# Optional environment:
#   SIM_RUNTIME      simctl runtime identifier (default: newest installed iOS)
#   SIM_DEVICE_TYPE  simctl device type name   (default: newest iPhone that runtime supports)
set -eu
cd "$(dirname "$0")/.."

runtime="${SIM_RUNTIME:-}"
if [ -z "$runtime" ]; then
    runtime=$(xcrun simctl list runtimes available \
        | sed -nE 's/^iOS (2[6-9]|[3-9][0-9])\..* - (com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]+)$/\2/p' \
        | tail -1)
fi
if [ -z "$runtime" ]; then
    echo "error: no iOS 26 or later Simulator runtime is installed (Xcode > Settings > Components)." >&2
    exit 1
fi

name="MindCore-keychain-$$"
udid=""
cleanup() {
    if [ -n "$udid" ]; then
        xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
        xcrun simctl delete "$udid" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ -n "${SIM_DEVICE_TYPE:-}" ]; then
    udid=$(xcrun simctl create "$name" "$SIM_DEVICE_TYPE" "$runtime")
else
    # Newest iPhone first; the first one this runtime accepts is used.
    for type in $(xcrun simctl list devicetypes \
        | sed -nE 's/^iPhone.* \((com\.apple\.CoreSimulator\.SimDeviceType\.[^)]+)\)$/\1/p' \
        | tail -r); do
        if udid=$(xcrun simctl create "$name" "$type" "$runtime" 2>/dev/null); then
            break
        fi
        udid=""
    done
fi
if [ -z "$udid" ]; then
    echo "error: couldn't create an iPhone Simulator with $runtime." >&2
    exit 1
fi
echo "Simulator $name ($udid, $runtime)"

# TEST_RUNNER_ variables reach the test process without the prefix:
# MINDCORE_REQUIRE_KEYCHAIN makes a missing keychain fail the run rather
# than skip every keychain suite.
TEST_RUNNER_MINDCORE_REQUIRE_KEYCHAIN=1 xcodebuild test \
    -project TestHost/KeychainTestHost.xcodeproj \
    -scheme KeychainTestHost \
    -destination "id=$udid" \
    -derivedDataPath .build/keychain-test-host \
    CODE_SIGN_IDENTITY=- \
    DEVELOPMENT_TEAM=

