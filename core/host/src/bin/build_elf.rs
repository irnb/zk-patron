//! Force-build the SP1 guest ELF (`zkgit-guest`) via Docker.
//!
//! Resolves `zkgit-lib = { path = "../../lib" }` inside the container by
//! setting `workspace_directory` to the project root (so the bind mount
//! includes `lib/`).

use sp1_build::BuildArgs;

fn main() {
    let project_root = std::env::current_dir()
        .expect("cwd")
        .canonicalize()
        .expect("canonicalize cwd");
    // If we're invoked via `cargo run -p zkgit-host --bin build-elf`,
    // CARGO_MANIFEST_DIR is `core/host/`; the project root is two levels
    // up. Otherwise trust cwd.
    let project_root = std::env::var("CARGO_MANIFEST_DIR")
        .map(|s| std::path::PathBuf::from(s).parent().unwrap().parent().unwrap().to_path_buf())
        .unwrap_or(project_root);

    let args = BuildArgs {
        docker: true,
        workspace_directory: Some(project_root.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let guest_dir = project_root.join("core/guest");
    sp1_build::build_program_with_args(guest_dir.to_str().expect("utf-8 path"), args);
    println!("ELF built — see core/guest/target/elf-compilation/docker/...");
}
