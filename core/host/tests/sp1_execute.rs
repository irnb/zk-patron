//! Smoke-test the SP1 guest ELF in execute mode (no Groth16 proving).
//!
//! Builds the same end-to-end witness used by the `prove-demo` bin and
//! `tests/verify_e2e.rs`, runs it through SP1's RISC-V interpreter, and
//! asserts the public values committed by the guest decode to the
//! expected struct.
//!
//! Gated behind `SP1_EXECUTE_TEST=1` so normal `cargo test` runs don't pay
//! for SP1 SDK initialization.

use std::env;
use std::path::PathBuf;

use sp1_sdk::{ProverClient, SP1Stdin};

use zkgit_host::fixture::FixtureBuilder;
use zkgit_lib::public_values::PublicValuesStruct;

fn elf_path() -> PathBuf {
    PathBuf::from("../guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release/zkgit-guest")
}

#[test]
fn execute_guest_with_e2e_witness() {
    if env::var("SP1_EXECUTE_TEST").is_err() {
        eprintln!("skipping: set SP1_EXECUTE_TEST=1 to run this");
        return;
    }
    let elf = std::fs::read(elf_path())
        .expect("elf must exist; run `cargo build -p zkgit-host` (no SP1_SKIP_BUILD)");

    let fixture = FixtureBuilder::default().build();

    let mut stdin = SP1Stdin::new();
    stdin.write(&fixture.witness);

    let client = ProverClient::from_env();
    let (output, _report) = client.execute(&elf, &stdin).run().expect("guest execute");

    let pv = <PublicValuesStruct as alloy_sol_types::SolValue>::abi_decode(output.as_slice(), true)
        .expect("decoding committed PublicValuesStruct");
    assert_eq!(pv.recipient.0 .0, fixture.witness.claim.recipient);
    assert_eq!(pv.claimIndex, fixture.witness.claim.claim_index);
    eprintln!("OK — guest committed PV; nullifier = 0x{}", hex::encode(pv.nullifier.0));
}
