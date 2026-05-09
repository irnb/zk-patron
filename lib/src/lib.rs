//! Shared library for the SP1 git-contribution claim vault.
//!
//! This crate is consumed by both the SP1 guest program and the host
//! tooling. It contains:
//!
//! * `constants`    — protocol constants and domain tags
//! * `canonical`    — GitHub URL canonicalization
//! * `hashing`      — domain-separated keccak helpers
//! * `merkle`       — sorted-pair keccak Merkle inclusion proof
//! * `manifest`     — repo manifest JSON schema and leaf hashing
//! * `git_obj`      — Git commit object hashing and minimal parsing
//! * `ssh_sig`      — SSHSIG (Ed25519) parser and verifier
//! * `nullifier`    — nullifier derivation
//! * `claim_msg`    — fresh claim message construction
//! * `public_values`— Solidity-ABI-compatible public values struct
//! * `witness`      — private witness fed into the guest
//! * `verify`       — full claim verification routine

pub mod canonical;
pub mod claim_msg;
pub mod constants;
pub mod git_obj;
pub mod hashing;
pub mod manifest;
pub mod merkle;
pub mod nullifier;
pub mod public_values;
pub mod ssh_sig;
pub mod verify;
pub mod witness;

pub use constants::*;
