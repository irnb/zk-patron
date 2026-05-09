//! Build the SP1 guest ELF as part of `cargo build -p zkgit-script`.
//!
//! Runs `sp1-build` over the sibling `program/` crate. The compiled ELF is
//! placed at `target/elf-compilation/.../zkgit-program` and exposed to the
//! host via `sp1_sdk::include_elf!("zkgit-program")`.

fn main() {
    sp1_build::build_program("../program");
}
