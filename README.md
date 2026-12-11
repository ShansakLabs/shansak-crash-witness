# Shansak Crash Witness

Standalone Linux receipt signer and independent verification tools for the Shansak Crash V1 protocol. This project is not the Shansak platform, a wallet, a game server, a casino client or a financial settlement service. The Witness does not receive the crash point, seed or randomness and does not have financial signing authority. Its role is operator-hosted timing attestation, not independent third-party measurement.

## Contents

- `games/crash-witness/`: timing service, EIP-712 receipt signatures, ordered journal, clock handling, bounded local ingress, recovery and health observations.
- `games/crash/`: canonical integer math source, with a minimal standalone Rust wrapper (no Node addon).
- `transparency/`: independent JavaScript integer reference, shared round verifier, private player evidence verifier and Round Watcher.
- `tests/`: synthetic signature/settlement/observer tests. Repeated-byte private keys are deliberately public fixtures; they are never service keys. The historical Quicknet signature is public randomness, not a live Shansak round or player record.

## Build and test

Linux with a supported Rust toolchain, Node.js 22+ and npm. The Rust executable needs a compatible CPU architecture and libc on the deployment host. Run from repository root after Cargo.lock has been finalized and committed:

```sh
npm ci --ignore-scripts
npm test
cargo test --locked --release --manifest-path games/crash/Cargo.toml
cd games/crash-witness
cargo test --locked --release
cargo test --locked --release --features latency-profile
cargo build --locked --release
node tests/smoke.mjs
cargo build --locked --release --features latency-profile --target-dir target/latency-profile
mkdir -p .benchmark-tmp
TMPDIR="$PWD/.benchmark-tmp" WITNESS_TEST_COUNT=100 WITNESS_TEST_BATCH=100 node tests/latency.mjs
```

The smoke and latency tests use a private temporary Unix socket, synthetic keys and local journal. No backend, live chain or database is required. The latency test is not a browser or production-capacity benchmark. The binary and tests use Linux-specific facilities; other platforms are not claimed supported.

## Verify evidence

```sh
node transparency/verifyRound.cjs TRUST.json ROUND.json
node transparency/verifyPlayer.cjs TRUST.json PRIVATE_RESULT.json
node transparency/roundWatcher.cjs https://YOUR-HOST/api/crash/transparency TRUST.json STATE.json --watch
```

A trust file must be independently pinned by the observer, with `version: shansak-crash-trust-v1`, EIP-712 domain, keeper and timing signer, verifier and Channels addresses, Quicknet profile and rules hash. Obtain the authentic profile from an independently trusted deployment reference; never treat keys sent by the evidence endpoint alone as identity authentication. `tests/verification.test.cjs` contains a complete synthetic example. The watcher requires a published endpoint supporting `/rounds?after=`, `/round/:id` and `/head`. The shown hostname is a placeholder, not a claim that a live service exists. The watcher records local observation timestamps and signed conflicts across restarts; it exits with an error on verification or transport failure. Preserve its checkpoint and investigate errors rather than deleting it. A single watcher process should own each state file. Run on a machine independent of the operator for useful independent observations.

Private player evidence can contain wallet/account/session addresses, wagers, balance and signatures. Keep it private; do not upload it to this repository or public issue trackers. The public watcher needs only public round commitments/reveals and signed heads.

## What the proof establishes, and what it does not

- The round verifier checks the signed pinned schedule, BLS beacon, committed seed and integer result. The private verifier also checks normal settlement evidence, signatures, payout and Channel balance arithmetic. Offline proofs are not verification of historic on-chain collateral, registry or smart-wallet authority, nor a proof of all disputes or timeouts.
- An accepted Witness receipt is evidence of observed arrival, not a payout. The timestamp is sampled after the entire local socket frame is read. It does not establish when a user clicked, or when an Internet packet reached the operator. Unacknowledged, delayed or dropped requests remain an operator-trust limitation.
- An operator controlling the host can interfere with routing, clocks or deployed software. Publishing source is not remote attestation of the running executable. An external watcher can retain signed conflicts it observes but cannot prove completeness of the transcript, every journal transition or absence of forks never shown to it.
- Signed receipts are released after a successful grouped journal sync. Actual physical power-loss durability depends on storage. Large historical archive recovery is bounded and requires operational maintenance; see the service README. The code is not an independent security audit or production readiness certificate.

## Configuration and protocol

See [Witness service documentation](games/crash-witness/README.md). Never provide a keeper private key or a full backend environment to the Witness. Use a dedicated timing key and private journal directory, with least-privilege socket access. No real service keys or live runtime files are included here.
