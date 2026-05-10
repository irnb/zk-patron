//! Print the SP1 program verification key (32 bytes hex).
//!
//! Used by the e2e shell script to seed `ClaimVault`'s constructor before
//! we kick off real Groth16 proving.

use anyhow::Result;
use clap::Parser;

#[derive(Parser, Debug)]
struct Args {
    /// Optional file path to write the vkey (also prints to stdout).
    #[arg(long)]
    out: Option<std::path::PathBuf>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let vkey = zkgit_host::prover::extract_vkey()?;
    let s = format!("0x{}\n", hex::encode(vkey));
    if let Some(p) = &args.out {
        std::fs::write(p, &s)?;
    }
    print!("{s}");
    Ok(())
}
