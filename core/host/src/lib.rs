//! Host-side helpers: manifest builder, witness assembly, prover wrapper,
//! contract bindings.
//!
//! See `bin/zkgit.rs` for the CLI entry point.

pub mod contract;
pub mod fixture;
pub mod fixture_dump;
pub mod manifest_io;
pub mod preflight;
pub mod prover;
pub mod rpc;
pub mod witness_builder;
