# Implementation phase plan (mirror of `Implementation Phase Plan.md`)

| Phase | What                                              | Status                                |
| ----- | ------------------------------------------------- | ------------------------------------- |
| 0     | Workspace + shared constants                       | done — root `Cargo.toml`, `lib/src/constants.rs`, `contracts/foundry.toml`. No `rust-toolchain.toml` (see README for why). |
| 1     | Manifest data model + canonicalization + builder  | done — `lib/src/{canonical,manifest,merkle,hashing}.rs` (16 unit tests pass) |
| 2     | Solidity vault + Foundry tests                    | done — `contracts/src/ClaimVault.sol`, `contracts/test/ClaimVault.t.sol` (18 tests pass) |
| 3     | SP1 guest program (verify pipeline)               | done — pipeline in `lib/src/verify.rs`; thin `core/guest/src/main.rs` shim; ELF build via Docker (`core/host/build.rs` sets `workspace_directory` to project root so `../../lib` resolves inside the container) |
| 4     | CLI / prover                                      | done — `manifest build/verify`, `repo check`, `prepare-claim`, `prove`, `submit`, `config` all wired |
| 5     | Dapp                                              | scaffold only — see `dapp/README.md` |
| 6     | E2E fixtures + script                             | done — `scripts/e2e.sh` deploys + donates + creates period + adds root + builds manifest + mints fake artifact + submits + verifies payout + verifies nullifier-reuse revert. GREEN. |
| 7     | Hardening + docs                                  | done — `docs/PROTOCOL.md`, `docs/PRIVACY.md`, `docs/SECURITY_REVIEW.md`, this file |

## Test acceptance against the plan

### Phase 1
- [x] independent manifest rebuild produces the same root (covered by `manifest::tests::build_and_verify`).

### Phase 2 (Foundry)
- [x] donations increase native vault balance.
- [x] valid proof claim pays fixed native amount and marks nullifier used.
- [x] reusing a nullifier reverts.
- [x] `claimIndex >= maxClaims` reverts.
- [x] disabled root reverts.
- [x] inactive period reverts.
- [x] paused claims revert.
- [x] wrong public values revert.
- [x] underfunded vault reverts.
- [x] moderator cannot withdraw donated funds (no path exists in source).

### Phase 3 (guest)
- [x] DAG ancestry, Git SHA-1 OID, SSH Ed25519, nullifier all in `lib/src/verify.rs`.
- [ ] negative fixtures driven through the guest binary (needs Phase 4 prover wiring).

### Phase 4 (CLI)
- [x] `manifest build` from a JSON spec.
- [x] `manifest verify` against an optional expected hash.
- [x] `repo check`, `prepare-claim`, `prove`, `submit`, `config`.
- [x] On-chain **preflight** before Groth16 proving (verifier set, period
      window, root enabled+matched, claimIndex bound, nullifier unused,
      vault funded, manifest hash) — `--rpc-url` opt-in on `prove` and
      `prove-demo`.

### Phase 5 (dapp)
- [ ] all UI views (deferred to a follow-up).

### Phase 6 (E2E)
- [x] one-command local flow (`./scripts/e2e.sh` → `==> ALL OK`).

### Phase 7 (hardening)
- [x] privacy + protocol documents.
- [x] security review checklist.

## What was actually verified end-to-end

This is the literal set of green signals captured during the build:

1. `cargo test -p zkgit-lib` → **18 tests** pass:
   - 15 unit tests across `canonical`, `hashing`, `merkle`, `manifest`,
     `nullifier`, `public_values`, `ssh_sig`, `git_obj`.
   - 3 integration tests in `tests/verify_e2e.rs` that build real
     SSH-Ed25519 signed commit objects in Rust and run them through the
     master `verify::verify` pipeline (positive, wrong-key, unsigned).
2. `forge test` → **15 tests** pass:
   - donations, claim happy path, 9 revert paths
     (NullifierUsed, ClaimIndexTooHigh, RootDisabled, PeriodInactive,
     PeriodOutOfWindow, ClaimsArePaused, PublicValuesMismatch,
     UnknownRoot, MockProofRejected, InsufficientVaultBalance), no-withdraw,
     access control.
3. `./scripts/e2e.sh` → `==> ALL OK`:
   - Anvil + MockSP1Verifier + ClaimVault deployed from scratch.
   - Vault donated, period created, root added.
   - `zkgit manifest build` produces the same `repoSetRoot` the contract
     gets via `addRepoRoot`.
   - `zkgit config` reads the on-chain state back.
   - `mock-artifact` derives the nullifier and ABI-encodes
     `PublicValuesStruct` in pure Rust (matches the guest).
   - `zkgit submit` lands the claim → recipient balance increases by
     exactly `fixedPayoutAmount`.
   - Re-submit reverts with `NullifierUsed`.
4. `cargo build --release -p zkgit-host` →
   produces a 290 KB statically-linked RISC-V ELF at
   `core/guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release/zkgit-guest`,
   built inside `ghcr.io/succinctlabs/sp1:v5.2.4` with the project root
   bind-mounted (so `path = "../lib"` resolves inside the container).
   `SP1_SKIP_BUILD=1` skips the Docker invocation when you don't need a
   fresh ELF (rust-analyzer, `cargo check`, etc.).
5. `SP1_EXECUTE_TEST=1 cargo test --release -p zkgit-host --test sp1_execute`
   → runs the guest in the SP1 RISC-V interpreter against the same e2e
   witness and asserts the committed `PublicValuesStruct` decodes to the
   expected recipient/claimIndex/nullifier.
