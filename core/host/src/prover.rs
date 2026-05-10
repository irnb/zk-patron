//! SP1 host wrapper.
//!
//! Builds the guest's [`Witness`], invokes `sp1_sdk::ProverClient`, and
//! returns the Groth16 proof + ABI-encoded public values ready for the
//! `ClaimVault.claim(...)` call.

use anyhow::{Context, Result};
use sp1_sdk::{HashableKey, ProverClient, SP1Stdin};

use zkgit_lib::witness::Witness;

/// Path within the cargo target directory where `sp1_build::build_program`
/// drops the compiled guest ELF.
///
/// `sp1_sdk::include_elf!("zkgit-guest")` resolves this path at compile
/// time via the env vars `sp1_build` writes. We don't use the macro here
/// because we want this module to compile even when the ELF hasn't been
/// built yet (`SP1_SKIP_BUILD=1` in iterative loops).
pub const GUEST_ELF_NAME: &str = "zkgit-guest";

/// Outputs of a successful proving run.
pub struct ProveOutput {
    /// Bytes accepted by `ClaimVault.claim(... proofBytes ...)`.
    pub proof_bytes: Vec<u8>,
    /// ABI-encoded `PublicValuesStruct`.
    pub public_values: Vec<u8>,
    /// SP1 program verification key (32 bytes); save in moderator config.
    pub vkey_hash: [u8; 32],
}

pub fn prove_groth16(witness: &Witness) -> Result<ProveOutput> {
    let elf = load_elf().context("loading SP1 guest ELF — did you `cargo build -p zkgit-host` (no SP1_SKIP_BUILD)?")?;

    let mut stdin = SP1Stdin::new();
    stdin.write(witness);

    let client = ProverClient::from_env();
    let (pk, vk) = client.setup(&elf);
    let proof = client
        .prove(&pk, &stdin)
        .groth16()
        .run()
        .context("SP1 Groth16 proving failed")?;

    let public_values = proof.public_values.to_vec();
    let proof_bytes = proof.bytes();
    let vkey_hash = vkey_to_bytes32(&vk)?;

    Ok(ProveOutput { proof_bytes, public_values, vkey_hash })
}

/// Read the ELF and run only `client.setup()` (fast — seconds) to obtain
/// the SP1 program verification key as 32 bytes. Useful when the on-chain
/// `ClaimVault` constructor needs the vkey before we've generated a proof.
pub fn extract_vkey() -> Result<[u8; 32]> {
    let elf = load_elf().context("loading SP1 guest ELF")?;
    let client = ProverClient::from_env();
    let (_pk, vk) = client.setup(&elf);
    vkey_to_bytes32(&vk)
}

fn vkey_to_bytes32(vk: &sp1_sdk::SP1VerifyingKey) -> Result<[u8; 32]> {
    let vkey_hex = vk.bytes32();
    let vkey_hex = vkey_hex.trim_start_matches("0x");
    let vkey_vec = hex::decode(vkey_hex).context("decoding SP1 vkey hash")?;
    let mut vkey_hash = [0u8; 32];
    vkey_hash.copy_from_slice(&vkey_vec);
    Ok(vkey_hash)
}

/// Try a couple of standard SP1 ELF locations.
fn load_elf() -> Result<Vec<u8>> {
    use std::path::PathBuf;
    let candidates: &[PathBuf] = &[
        // Run from project root (typical for `cargo run -p zkgit-host`).
        PathBuf::from("core/guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release").join(GUEST_ELF_NAME),
        PathBuf::from("core/guest/target/elf-compilation/riscv32im-succinct-zkvm-elf/release").join(GUEST_ELF_NAME),
        // Run from `core/host/` (cargo test cwd).
        PathBuf::from("../guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release").join(GUEST_ELF_NAME),
        PathBuf::from("../guest/target/elf-compilation/riscv32im-succinct-zkvm-elf/release").join(GUEST_ELF_NAME),
        // Older / fallback locations.
        PathBuf::from("target/elf-compilation/riscv32im-succinct-zkvm-elf/release").join(GUEST_ELF_NAME),
    ];
    for p in candidates {
        if p.is_file() {
            return std::fs::read(p).map_err(Into::into);
        }
    }
    anyhow::bail!("SP1 guest ELF not found in any known location; expected one of: {:?}", candidates)
}
