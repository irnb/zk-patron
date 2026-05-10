# ZkPatron

**Zero-knowledge patronage for open-source contributors.**

ZkPatron lets donors fund a public vault that pays open-source
contributors a fixed reward for proving — privately — that they signed
a commit in a maintainer-approved repo. The contributor's GitHub
identity, the specific repo, the commit, and the SSH signing key all
stay hidden behind an SP1 Groth16 proof. Only the recipient address,
the period, and the payout amount are public.

## The problem

Onchain payouts to OSS contributors are a privacy disaster. The moment
your wallet receives a grant, anyone can browse your commit history and
link your GitHub identity to your onchain identity — and from there to
every transaction you ever made. Existing contributor-funding tools
either require KYC, leak the donor↔recipient link onchain, or aren't
web3-native at all. ZkPatron decouples the two sides of the payment:
donors and the moderator publish things publicly, contributors prove
eligibility and collect privately.

## How it works

```
   Donors ─────────► ┌──────────────┐
                     │              │
   Moderator ──────► │  ClaimVault  │ ◄────── Contributor
   (curates repos    │  (onchain)   │         (zk proof)
    + opens periods) └──────┬───────┘
                            │
                            ▼
                  Fixed payout to a
                  fresh recipient address
```

1. **Donors** call `donate()` on the vault with native asset.
2. **The moderator multisig** publishes a manifest listing approved
   GitHub repos, then registers its Merkle root onchain via
   `addRepoRoot(...)` and opens a claim period.
3. **A contributor** who controls an SSH Ed25519 key that signed at
   least one commit in any approved repo runs the `zkgit` CLI to
   produce a Groth16 proof, then submits it via `claim(...)` to receive
   the fixed payout at any address they choose.

The proof attests to membership in the approved-repo set without
revealing which member. A per-key nullifier prevents double-claims for
the same `(period, claimIndex)` slot.

## Roles

| Role | What they do | Trust assumption |
|---|---|---|
| **Donor** | Sends native asset to the vault | None — donations are unconditional |
| **Moderator** | Multisig that publishes the approved repo set, opens claim periods, and can pause | Honest curation of the repo list |
| **Contributor** | Holds an SSH Ed25519 key that signed a qualifying commit; produces a proof and submits it onchain | None |

## Privacy properties

**Hidden by the proof:** which repo, which commit, which signing key,
the Merkle/DAG path.
**Public onchain:** recipient address, period id, claim index, payout
amount, claim timing, nullifier.

For the full threat model and known linkability caveats, see
[`docs/PRIVACY.md`](docs/PRIVACY.md).

## Repo layout

| Path | What |
|---|---|
| `core/host/` | Contributor & moderator CLI (`zkgit`), prover wrapper, witness builder, contract bindings, preflight |
| `core/guest/` | SP1 zkVM guest crate (thin shim over `lib::verify`) |
| `lib/` | `zkgit-lib`: shared verify pipeline, manifest, public values, constants |
| `contracts/` | Foundry project with the `ClaimVault` contract |
| `dapp/` | Web UI for vault status / claim submission / admin |
| `examples/` | Example inputs (e.g. `manifest_spec.example.json`) |
| `scripts/` | `e2e.sh`, `e2e_real.sh`, `_run_init.sh` (per-run output under `scripts/runs/<UTC>-<flavor>/`) |
| `docs/` | Protocol, privacy, security review, implementation phases |

> **`ZkPatron` vs `zkgit`**: ZkPatron is the protocol and product name.
> `zkgit` is the underlying Rust library and CLI tool that implements
> the SP1 prover, manifest builder, and submitter. The crate names
> (`zkgit-lib`, `zkgit-host`, `zkgit-guest`) and the CLI binary
> intentionally stay as `zkgit`.

## Quickstart

### As a contributor

```sh
# 1. Emit the canonical claim-message bytes to sign with your SSH key
cargo run --release -p zkgit-host --bin zkgit -- prepare-claim \
  --root-id <hex> --period-id <n> --recipient <addr> \
  --claim-index <n> --chain-id <n> --contract <addr> \
  --fixed-payout-wei <wei> \
  --out claim.msg --key-fp-out keyfp.msg

# 2. Sign both messages with `ssh-keygen -Y sign` (see docs/PROTOCOL.md)
# 3. Generate the SP1 Groth16 proof
cargo run --release -p zkgit-host --bin zkgit -- prove \
  --manifest <manifest.json> --repo <local-clone> --index <n> ...

# 4. Submit the proof to the vault
cargo run --release -p zkgit-host --bin zkgit -- submit ...
```

### As a moderator

```sh
# Build & verify a manifest of approved repos
cargo run --release -p zkgit-host --bin zkgit -- \
  manifest build --input examples/manifest_spec.example.json --out manifest.json
cargo run --release -p zkgit-host --bin zkgit -- \
  manifest verify --path manifest.json
# Then publish the manifest URL/hash via ClaimVault.addRepoRoot(...)
```

### As a donor

```sh
cast send <vault-address> "donate()" --value <amount> --rpc-url <rpc>
```

## Build & test

```sh
# Lib + contracts only (no SP1 toolchain needed)
SP1_SKIP_BUILD=1 cargo test --workspace
( cd contracts && forge test -vv )

# Full build including the SP1 guest ELF (Docker required)
cargo build --release -p zkgit-host
# ELF lands at core/guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release/zkgit-guest

# End-to-end against a local chain
./scripts/e2e.sh         # fast — uses MockSP1Verifier
./scripts/e2e_real_cli.sh   # ~minutes — full contributor CLI path with mock SP1 (real ssh-keygen + git + manifest + zkgit prove)
./scripts/e2e_real.sh    # ~18 min — real Groth16 proof + real SP1VerifierGroth16
```

> `core/host/build.rs` invokes the SP1 Docker build by default. Set
> `SP1_SKIP_BUILD=1` (e.g. for `cargo check` / rust-analyzer) to skip
> it when you don't need a fresh ELF.

## Toolchain

- Rust **1.81+** for the host (the SP1 guest builds inside Docker with
  SP1's pinned toolchain — see [`core/host/build.rs`](core/host/build.rs))
- SP1 **5.x or 6.x** (`sp1up`)
- Foundry (any recent stable; tested with 1.5.x)
- Docker (only when building the SP1 guest ELF)
- Node 20+

The repo intentionally has no `rust-toolchain.toml` — the SP1 RISC-V
rustc rejects flags that modern cargo emits, and forcing a host
toolchain inside the Docker container would re-trigger the mismatch.
The host uses your default `cargo`; the guest uses SP1's bundled
toolchain inside the SP1 image.

## Status

| Phase | Status |
|---|---|
| 0 | done — workspace, toolchain pin, shared constants |
| 1 | done — `lib::manifest` (15 unit tests pass) |
| 2 | done — `ClaimVault.sol` + Foundry tests (15 tests pass) |
| 3 | done — `lib::verify` (3 e2e tests with real SSH-Ed25519 commits) |
| 4 | done — full CLI: `manifest build/verify`, `repo check`, `prepare-claim`, `prove`, `submit`, `config` |
| 5 | scaffold — `dapp/README.md` |
| 6 | done — `e2e.sh` GREEN with `MockSP1Verifier`. **`e2e_real.sh` GREEN with real `SP1VerifierGroth16` v5.0.0 + a real ~18 min CPU Groth16 proof** (deploy → donate → period → root → manifest → real proof → on-chain verify → payout → reuse-revert) |
| 7 | done — protocol/privacy/security/phases docs |

## Docs

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — proof statement, public values, witness, guest verification steps
- [`docs/PRIVACY.md`](docs/PRIVACY.md) — what's hidden, what's public, threat model
- [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) — internal security review
- [`docs/IMPLEMENTATION_PHASES.md`](docs/IMPLEMENTATION_PHASES.md) — phase plan

## License

Apache-2.0
