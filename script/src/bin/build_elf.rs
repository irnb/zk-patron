//! Force-build the SP1 guest ELF (the same work `script`'s build.rs does).
//!
//! Useful in CI scripts that need the ELF without otherwise compiling the
//! script binaries.

fn main() {
    sp1_build::build_program("../program");
    println!("ELF built; check target/elf-compilation/...");
}
