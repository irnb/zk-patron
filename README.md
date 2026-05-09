# SP1 Git-Contribution Private Claim Vault (zkgit)

A vault where donors fund a native-asset pool, a moderator multisig publishes enabled
repo-set roots, and contributors generate **SP1 Groth16 proofs** that they control an
SSH Ed25519 key that signed at least one qualifying Git commit in a supported GitHub
repo.

Claims reveal **recipient, period, root id, claim index, amount, and timing**, but
hide the **repo, commit, contributor signing key, and DAG path**.

## Workspace

| Path         | What                                                |
| ------------ | --------------------------------------------------- |
| `lib/`       | Shared types: public values, manifest, constants    |
| `program/`   | SP1 guest program (the proof statement)             |
| `script/`    | Rust host: `cli`, `prove`, `manifest`, `verify`     |
| `contracts/` | Foundry project with the `ClaimVault` contract      |
| `dapp/`      | Web UI for vault status / claim submission / admin  |
| `fixtures/`  | Deterministic test repos and example manifests      |
| `scripts/`   | `e2e.sh`, etc.                                      |

## Toolchain

Pinned in `rust-toolchain.toml` and `foundry.toml`. Required:

- Rust **1.95.0** (`rustup show`)
- SP1 **5.0** (`sp1up && cargo prove --version`)
- Foundry (any recent stable; tested with 1.5.x)
- Node 20+

## Quickstart

```sh
# 1. Build
cargo build --release
( cd contracts && forge build )

# 2. Run unit tests
cargo test --workspace
( cd contracts && forge test -vv )

# 3. Local end-to-end (Anvil + fixture repo + 2 claims)
./scripts/e2e.sh
```

## Status

This repo follows the phase plan in
[`docs/IMPLEMENTATION_PHASES.md`](docs/IMPLEMENTATION_PHASES.md). See
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the proof statement and
[`docs/PRIVACY.md`](docs/PRIVACY.md) for what is and is not hidden.
