//! `zkgit` — the contributor + moderator CLI.
//!
//! Subcommands:
//!
//! * `manifest build`   — assemble a moderator-signed manifest.
//! * `manifest verify`  — fetch / load and verify a manifest.
//! * `repo check`       — verify the local repo matches a manifest entry.
//! * `prove`            — generate an SP1 Groth16 claim proof.
//! * `claim`            — submit a proof artifact to the on-chain vault.
//! * `config`           — read on-chain vault state.
//!
//! Most subcommands are wired to stubs in this v1; `manifest build` and
//! `manifest verify` are functional.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use zkgit_lib::manifest::{build_manifest, RepoInput};
use zkgit_script::manifest_io::{load_manifest, save_manifest, verify_with_hash};

#[derive(Parser, Debug)]
#[command(name = "zkgit", version, about = "SP1 git-contribution claim vault CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Manifest tooling.
    #[command(subcommand)]
    Manifest(ManifestCmd),
    /// Inspect a local clone against a manifest entry.
    Repo {
        #[command(subcommand)]
        cmd: RepoCmd,
    },
    /// Generate an SP1 Groth16 claim proof.
    Prove(ProveArgs),
    /// Submit a previously generated claim artifact.
    Claim(ClaimArgs),
    /// Read on-chain vault state.
    Config(ConfigArgs),
}

#[derive(Subcommand, Debug)]
enum ManifestCmd {
    /// Build a manifest from a TOML/JSON spec of repos.
    Build {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a manifest file (and optionally check its hash).
    Verify {
        #[arg(long)]
        path: PathBuf,
        /// Expected `0x...` keccak hash of the canonical JSON serialization.
        #[arg(long)]
        hash: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum RepoCmd {
    /// Check that a local clone matches a manifest entry.
    Check {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        repo: PathBuf,
        /// Index into manifest.repos[] to compare against.
        #[arg(long)]
        index: usize,
    },
}

#[derive(Parser, Debug)]
struct ProveArgs {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    repo: PathBuf,
    #[arg(long)]
    index: usize,
    #[arg(long)]
    recipient: String,
    #[arg(long)]
    period_id: u64,
    #[arg(long)]
    claim_index: u64,
    #[arg(long)]
    chain_id: u64,
    #[arg(long)]
    contract: String,
    #[arg(long)]
    fixed_payout_wei: u128,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Parser, Debug)]
struct ClaimArgs {
    #[arg(long)]
    artifact: PathBuf,
    #[arg(long)]
    rpc_url: String,
    #[arg(long)]
    contract: String,
    #[arg(long)]
    private_key_env: String,
}

#[derive(Parser, Debug)]
struct ConfigArgs {
    #[arg(long)]
    rpc_url: String,
    #[arg(long)]
    contract: String,
}

#[derive(serde::Deserialize)]
struct ManifestSpec {
    root_id_hex: String,
    period_id: u64,
    generated_at: String,
    repos: Vec<ManifestSpecRepo>,
}

#[derive(serde::Deserialize)]
struct ManifestSpecRepo {
    original_url: String,
    branch: String,
    start_head_hex: String,
    end_head_hex: String,
    repo_salt_hex: String,
    rules_hash_hex: String,
}

fn parse_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N]> {
    let stripped = s.trim_start_matches("0x");
    let bytes = hex::decode(stripped).with_context(|| format!("hex decode {field}"))?;
    let arr: [u8; N] = bytes.try_into().map_err(|_| anyhow::anyhow!("{field} must be {N} bytes"))?;
    Ok(arr)
}

fn cmd_manifest_build(input: &PathBuf, out: &PathBuf) -> Result<()> {
    let spec_raw = std::fs::read_to_string(input)
        .with_context(|| format!("reading manifest spec {}", input.display()))?;
    let spec: ManifestSpec = serde_json::from_str(&spec_raw)
        .context("parsing manifest spec JSON")?;
    let root_id = parse_hex::<32>(&spec.root_id_hex, "root_id_hex")?;
    let mut inputs = Vec::with_capacity(spec.repos.len());
    for r in spec.repos {
        inputs.push(RepoInput {
            original_url: r.original_url,
            branch: r.branch,
            start_head: parse_hex::<20>(&r.start_head_hex, "start_head_hex")?,
            end_head: parse_hex::<20>(&r.end_head_hex, "end_head_hex")?,
            repo_salt: parse_hex::<32>(&r.repo_salt_hex, "repo_salt_hex")?,
            rules_hash: parse_hex::<32>(&r.rules_hash_hex, "rules_hash_hex")?,
        });
    }
    let manifest = build_manifest(root_id, spec.period_id, spec.generated_at, inputs)?;
    save_manifest(out, &manifest)?;
    println!("wrote {}", out.display());
    println!("repoSetRoot = {}", manifest.repo_set_root_hex);
    Ok(())
}

fn cmd_manifest_verify(path: &PathBuf, hash: &Option<String>) -> Result<()> {
    let m = load_manifest(path)?;
    let expected = match hash {
        Some(s) => Some(parse_hex::<32>(s, "hash")?),
        None => None,
    };
    let root = verify_with_hash(&m, expected)?;
    println!("OK — repoSetRoot = 0x{}", hex::encode(root));
    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Manifest(ManifestCmd::Build { input, out }) => cmd_manifest_build(&input, &out),
        Cmd::Manifest(ManifestCmd::Verify { path, hash }) => cmd_manifest_verify(&path, &hash),
        Cmd::Repo { .. } => {
            anyhow::bail!("`repo check` not yet implemented in v1 scaffold")
        }
        Cmd::Prove(_) => {
            anyhow::bail!("`prove` not yet implemented in v1 scaffold")
        }
        Cmd::Claim(_) => {
            anyhow::bail!("`claim` not yet implemented in v1 scaffold")
        }
        Cmd::Config(_) => {
            anyhow::bail!("`config` not yet implemented in v1 scaffold")
        }
    }
}
