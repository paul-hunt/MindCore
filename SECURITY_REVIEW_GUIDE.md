# Reviewing a change to MindCore

For anyone changing MindCore, person or coding agent. Read this before changing anything in `Sources/`, and before changing how an app calls MindCore. It turns the December 2026 external review's findings into rules, so the same mistakes aren't made again.

The three documents it relies on:

- [`SECURITY_DESIGN.md`](SECURITY_DESIGN.md): how MindCore works, and where each guarantee is enforced;
- [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md): what must stay true;
- [`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md): how it is tested.

## Is this change security-sensitive?

Almost everything in MindCore is. Treat a change as security-sensitive if it touches any of:

- keys, key derivation, signatures, encryption, padding or nonces;
- anything stored in the keychain, or the inbox's files;
- the device list, envelopes, chains, checkpoints, compaction or key history;
- pairing, device transfer, recovery, backups or the capture inbox;
- `MindAPI`: sessions, retries, the allowlist, the transport or certificate pins;
- a decoder of anything that comes from the server, a file, a QR code or another device;
- error handling in any of the above, including `try?`;
- a document's claim about any of the above.

## Before writing code

1. Find the section of `SECURITY_DESIGN.md` that describes what you are changing, and the invariants that name it.
2. Write down which invariants the change could affect. If it would make one untrue, stop: that is a design decision, to be made and written down first.
3. Find the tests those invariants list. They are the minimum that must still pass for the same reason.

## Rules

These come from findings that were real. Each says what to do and why.

### Formats and derivation

- **Never change a shipped label, layout, version byte or enumerated value** (INV-036). Add a new version and keep reading the old one where the design says. `KeyDomain`, the signed-content layouts, `DeviceListAction` and `EnvelopeHeader` are fixed.
- **Never change what the recovery words derive** (INV-032), even to remove an unreachable trap: existing words would stop opening the journal.
- **Never regenerate a fixed vector to make a test pass.** A changed vector is a changed format.
- **A signature covers exactly what is trusted.** If a reader relies on a value, the signature or the AEAD covers it, or the document says it doesn't (INV-010).

### Keys and stored state

- **Never delete or replace a key until its replacement is in place, and never replace one that differs** (INV-003, INV-005). Saving again accepts the same contents and refuses others (`conflictingItem`). No delete-then-add.
- **A failed stronger protection never chooses a weaker one** (INV-025). Fall back to a weaker tier only on a condition proved directly (the device has no passcode), never on an error.
- **An error is never "absent"** (INV-017, INV-030). `(try? exists(…)) ?? false` and `try? load(…) ?? nil` may choose what to show; they must never decide whether to create, replace or delete.
- **Updating a value never changes its protection** (INV-029), and loading a key promises nothing about its protection (INV-028).
- **Held state for an operation in progress is add-once, bound to its account and operation, and removed only by naming it** (INV-026, INV-027).
- **A set-up step is done when it succeeded, not when its folder or item exists** (INV-023).

### Trust

- **Authenticated is not authorised** (INV-020). A valid signature shows who made something; whether they may comes from the verified device list, and only from it.
- **Prefer a checked operation that takes the verified list** to a rule the caller must remember. If an unchecked form is needed inside MindCore, make it internal or package-only.
- **Never trust a server-supplied list, key, position or authorisation state** for anything a device decides. The server's checks are defence in depth.
- **Account, epoch and position come from verified state, never from a separate parameter** that could disagree with it (INV-002).

### One-shot and lifetime

- **Anything whose counter is a nonce, or that may be used once, is non-copyable** (`~Copyable`), and closes for good after a failure (INV-011, INV-013).
- **Work started under one sign-in, account or epoch must not finish under another** (INV-001). Check at every suspension point, not only at the start.
- **Retries keep the same identity** (INV-022): the same idempotency key, the same held keys.

### Input

- **Every external input is bounded and checked before allocation** (INV-018, INV-031): lengths, counts, sizes, ranges, timestamps.
- **Decoders accept exactly what the encoder makes.** Accepting more is a legacy exception, named and documented.
- **No new `fatalError`, `precondition`, `try!` or force unwrap on input from outside.** One kept for input that can't occur needs its argument in `SECURITY_DESIGN.md` §14.

### Secrets

- **Never log keys, recovery words, decrypted records or anything sealed.** Not in errors' descriptions either.
- **Make no claim that secrets are erased from memory.** Swift and the frameworks don't allow that to be guaranteed. Keep recovery words only while shown or checked.

### Documents

- **A document claims only what the code enforces.** If the code doesn't check something, the document says who does (the caller, the server, the person), using the tags in `SECURITY_INVARIANTS.md`.
- **A caller's duty is written where the caller will read it**: in the type's doc comment, in `SECURITY_DESIGN.md`, and under the invariant.
- **Change the documents in the same commit as the code.**

## Tests the change needs

- A test that fails without the change, and passes with it. For a new check, turn it off once and see the test fail ([`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md), "Checking that a test can fail").
- For stored state: a failure at each keychain call it makes (`FaultInjectingKeychainBackend`).
- For a multi-step operation: what happens if it stops after each step.
- For a decoder: truncated, oversized, malformed and slice inputs.
- For a new invariant, or a test that covers one: list it in `SECURITY_INVARIANTS.md`.

## Before submitting

```sh
swift build -c release
swift test
Scripts/test-keychain.sh
Scripts/check-boundary.sh
Scripts/check-security-docs.sh
```

Then reread the diff against the rules above, and say in the commit message which invariants it touches and how they were checked.

## What not to do

- Don't add a fallback to make an error go away.
- Don't widen a public API to make a test easier; use `@testable import` or a debug-only helper.
- Don't move a check from MindCore to the caller.
- Don't change cryptographic choices (algorithms, sizes, modes) as part of another change.
- Don't describe a weakness that isn't fixed in an issue, commit message or document in this repository. Report it privately ([`SECURITY.md`](SECURITY.md)).
