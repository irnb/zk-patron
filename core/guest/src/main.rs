//! SP1 guest program for the git-contribution claim vault.
//!
//! Reads the [`Witness`](zkgit_lib::witness::Witness), runs
//! [`zkgit_lib::verify::verify`], and commits the resulting
//! [`PublicValuesStruct`](zkgit_lib::public_values::PublicValuesStruct) as
//! Solidity-ABI-encoded bytes for the on-chain verifier.

#![no_main]
sp1_zkvm::entrypoint!(main);

use alloy_sol_types::SolValue;
use zkgit_lib::{verify::verify, witness::Witness};

pub fn main() {
    let witness: Witness = sp1_zkvm::io::read();
    let pv = verify(&witness).expect("witness verification failed");
    let encoded = SolValue::abi_encode(&pv);
    sp1_zkvm::io::commit_slice(&encoded);
}
