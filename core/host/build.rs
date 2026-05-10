//! Build the SP1 guest ELF as part of `cargo build -p zkgit-host`.
//!
//! Always goes through Docker: the local SP1 RISC-V rustc rejects cargo
//! 1.81+'s `--remap-path-scope` flag, but `ghcr.io/succinctlabs/sp1:v5.2.4`
//! ships a matching cargo + rustc. `workspace_directory` is set to the
//! project root so the Docker bind mount includes `lib/` (our
//! `path = "../lib"` dependency).
//!
//! Set `SP1_SKIP_BUILD=1` to skip the SP1 invocation during iterative
//! `cargo check` / rust-analyzer runs that don't need a fresh ELF.

use sp1_build::BuildArgs;

fn main() {
    println!("cargo:rerun-if-env-changed=SP1_SKIP_BUILD");
    if std::env::var("SP1_SKIP_BUILD").is_ok() {
        println!("cargo:warning=SP1_SKIP_BUILD set; not building zkgit-guest ELF");
        return;
    }

    // CARGO_MANIFEST_DIR for `core/host/` is .../zkgit/core/host. Project
    // root is two levels up so the Docker bind mount sees `lib/` (the
    // guest depends on it via `path = "../../lib"`).
    let project_root = std::env::var("CARGO_MANIFEST_DIR")
        .map(|s| std::path::PathBuf::from(s).parent().unwrap().parent().unwrap().to_path_buf())
        .expect("CARGO_MANIFEST_DIR not set");

    let args = BuildArgs {
        docker: true,
        workspace_directory: Some(project_root.to_string_lossy().into_owned()),
        ..Default::default()
    };
    sp1_build::build_program_with_args("../guest", args);
}
