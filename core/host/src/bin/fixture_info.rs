//! Print and (optionally) dump everything about the deterministic e2e
//! fixture: program vkey, computed leaf/repoSetRoot, repo id hash, and a
//! complete on-disk snapshot under `--dump-fixture-dir` (real Git repo,
//! signing keys, raw commits, claim/key-fp messages + signatures,
//! metadata.json).
//!
//! All structured progress lines come from THIS binary so they show up
//! verbatim in `scripts/runs/<TS>-<flavor>/log.txt` (no shell synthesis).

use anyhow::Result;
use clap::Parser;

use zkgit_host::{fixture::FixtureBuilder, fixture_dump, prover::extract_vkey};

#[derive(Parser, Debug)]
struct Args {
    /// Write the program vkey hex here (also printed).
    #[arg(long)] vkey_out: std::path::PathBuf,
    /// Write the repoSetRoot hex here (also printed).
    #[arg(long)] repo_set_root_out: std::path::PathBuf,
    /// Optional: dump the full fixture (Git repo, signing key, raw commits,
    /// signatures) into this directory.
    #[arg(long)] dump_fixture_dir: Option<std::path::PathBuf>,
}

fn step(s: &str) {
    eprintln!("[fixture] {s}");
}

fn main() -> Result<()> {
    let args = Args::parse();

    step("building deterministic fixture (key seed=0xa1, repo=https://github.com/example/sample, branch=main)");
    let f = FixtureBuilder::default().build();
    step(&format!(
        "ed25519 signing pubkey = 0x{}",
        hex::encode(f.signing_key.verifying_key().to_bytes())
    ));
    step(&format!(
        "DAG path: end={} <- mid (signed) <- start={}",
        hex::encode(f.witness.end_head),
        hex::encode(f.witness.start_head),
    ));
    step(&format!(
        "repo_id_hash    = 0x{}",
        hex::encode(f.repo_id_hash_value)
    ));
    step(&format!(
        "leaf (single-leaf repoSetRoot) = 0x{}",
        hex::encode(f.leaf)
    ));

    step("running SP1 ProverClient::setup(elf) to derive program vkey ...");
    let vkey = extract_vkey()?;
    step(&format!("program vkey = 0x{}", hex::encode(vkey)));

    let vkey_s = format!("0x{}\n", hex::encode(vkey));
    let root_s = format!("0x{}\n", hex::encode(f.leaf));
    std::fs::write(&args.vkey_out, &vkey_s)?;
    std::fs::write(&args.repo_set_root_out, &root_s)?;
    step(&format!("wrote vkey  -> {}", args.vkey_out.display()));
    step(&format!("wrote root  -> {}", args.repo_set_root_out.display()));

    if let Some(dir) = args.dump_fixture_dir.as_deref() {
        step(&format!("dumping full fixture into {}", dir.display()));
        fixture_dump::dump(&f, dir)?;
        step("  - wrote metadata.json (seed, oids, repo_id_hash, leaf, claimed_index)");
        step("  - wrote signing-key.ed25519 (OpenSSH private key, mode 0600)");
        step("  - wrote signing-key.ed25519.pub (OpenSSH public key)");
        step("  - wrote commits/{start,mid,end}.raw (raw Git object bytes)");
        step("  - wrote claim-message.bin + claim-signature.pem");
        step("  - wrote key-fp-message.bin + key-fp-signature.pem");
        step(&format!(
            "  - wrote repo/ — real Git repo, branch=main, HEAD={}",
            hex::encode(f.witness.end_head)
        ));
    }

    print!("VKEY={vkey_s}");
    print!("REPO_SET_ROOT={root_s}");
    println!("REPO_ID_HASH=0x{}", hex::encode(f.repo_id_hash_value));
    Ok(())
}
