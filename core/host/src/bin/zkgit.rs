//! `zkgit` — the contributor + moderator CLI.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use zkgit_lib::{
    claim_msg::build_claim_message,
    constants::KEY_FP_MESSAGE,
    manifest::{build_manifest, RepoInput},
    witness::ClaimParams,
};
use zkgit_host::{
    manifest_io::{load_manifest, load_manifest_with_bytes, save_manifest, verify_with_hash},
    witness_builder::{build_witness, ProveInputs},
};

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
    #[command(subcommand)]
    Repo(RepoCmd),
    /// Emit the canonical claim-message bytes for the user to sign with
    /// `ssh-keygen -Y sign -n zk-git-claim-v1 -f <key> <message-file>`.
    PrepareClaim(PrepareClaimArgs),
    /// Generate an SP1 Groth16 claim proof.
    Prove(ProveArgs),
    /// Submit a previously generated claim artifact (or one from `prove`).
    Submit(SubmitArgs),
    /// Read on-chain vault state.
    Config(ConfigArgs),
}

#[derive(Subcommand, Debug)]
enum ManifestCmd {
    /// Build a manifest from a JSON spec of repos.
    Build {
        #[arg(long)] input: PathBuf,
        #[arg(long)] out: PathBuf,
    },
    /// Verify a manifest file (and optionally check its hash).
    Verify {
        #[arg(long)] path: PathBuf,
        #[arg(long)] hash: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum RepoCmd {
    /// Check that a local clone matches a manifest entry's window.
    Check {
        #[arg(long)] manifest: PathBuf,
        #[arg(long)] repo: PathBuf,
        #[arg(long)] index: usize,
    },
}

#[derive(Parser, Debug)]
struct PrepareClaimArgs {
    #[arg(long)] root_id: String,
    #[arg(long)] period_id: u64,
    #[arg(long)] recipient: String,
    #[arg(long)] claim_index: u64,
    #[arg(long)] chain_id: u64,
    #[arg(long)] contract: String,
    #[arg(long)] fixed_payout_wei: u128,
    /// Path the canonical claim-message bytes will be written to.
    #[arg(long)] out: PathBuf,
    /// Path the fixed key-fingerprint message bytes will be written to.
    #[arg(long)] key_fp_out: PathBuf,
}

#[derive(Parser, Debug)]
struct ProveArgs {
    #[arg(long)] manifest: PathBuf,
    #[arg(long)] repo: PathBuf,
    #[arg(long)] index: usize,
    #[arg(long)] recipient: String,
    #[arg(long)] root_id: String,
    #[arg(long)] period_id: u64,
    #[arg(long)] claim_index: u64,
    #[arg(long)] chain_id: u64,
    #[arg(long)] contract: String,
    #[arg(long)] fixed_payout_wei: u128,
    /// Path to the SSH signature produced by
    /// `ssh-keygen -Y sign -n zk-git-claim-v1 -f <key>` over the message
    /// bytes from `prepare-claim --out`.
    #[arg(long)] claim_sig: PathBuf,
    /// Path to the SSH signature produced by
    /// `ssh-keygen -Y sign -n zk-git-key-fp-v1 -f <key>` over the bytes
    /// from `prepare-claim --key-fp-out`. Deterministic per key.
    #[arg(long)] key_fp_sig: PathBuf,
    /// Output path for the artifact JSON.
    #[arg(long)] out: PathBuf,
    /// Optional: RPC URL for the on-chain preflight (skips the run if a
    /// trivially-checkable condition is wrong, saving a Groth16 prove).
    #[arg(long)] rpc_url: Option<String>,
    /// Skip the on-chain preflight even if `--rpc-url` is provided.
    #[arg(long, default_value_t = false)] skip_preflight: bool,
}

#[derive(Parser, Debug)]
struct SubmitArgs {
    #[arg(long)] artifact: PathBuf,
    #[arg(long)] rpc_url: String,
    #[arg(long)] contract: String,
    /// Env var that holds the submitter's hex-encoded private key.
    #[arg(long)] private_key_env: String,
}

#[derive(Parser, Debug)]
struct ConfigArgs {
    #[arg(long)] rpc_url: String,
    #[arg(long)] contract: String,
    #[arg(long)] period_id: Option<u64>,
    #[arg(long)] root_id: Option<String>,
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

#[derive(serde::Serialize, serde::Deserialize)]
struct ClaimArtifact {
    /// `0x..` hex.
    root_id: String,
    period_id: u64,
    recipient: String,
    claim_index: u64,
    fixed_payout_wei: String,
    nullifier: String,
    /// `0x..` hex.
    public_values: String,
    /// `0x..` hex.
    proof: String,
}

fn parse_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N]> {
    let stripped = s.trim_start_matches("0x");
    let bytes = hex::decode(stripped).with_context(|| format!("hex decode {field}"))?;
    let arr: [u8; N] = bytes.try_into().map_err(|_| anyhow::anyhow!("{field} must be {N} bytes"))?;
    Ok(arr)
}

fn fixed_payout_be(amount: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&amount.to_be_bytes());
    out
}

fn cmd_manifest_build(input: &PathBuf, out: &PathBuf) -> Result<()> {
    let spec_raw = std::fs::read_to_string(input)?;
    let spec: ManifestSpec = serde_json::from_str(&spec_raw)?;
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
    let (m, bytes) = load_manifest_with_bytes(path)?;
    let expected = match hash {
        Some(s) => Some(parse_hex::<32>(s, "hash")?),
        None => None,
    };
    let root = verify_with_hash(&m, &bytes, expected)?;
    println!("OK — repoSetRoot = 0x{}", hex::encode(root));
    Ok(())
}

fn cmd_repo_check(manifest_path: &PathBuf, repo_path: &PathBuf, index: usize) -> Result<()> {
    let m = load_manifest(manifest_path)?;
    let record = m.repos.get(index)
        .ok_or_else(|| anyhow::anyhow!("repo index {index} out of range"))?;
    println!("manifest entry: {}", record.canonical_url);
    println!("  branch:    {}", record.branch);
    println!("  startHead: {}", record.start_head_hex);
    println!("  endHead:   {}", record.end_head_hex);
    let start: [u8; 20] = parse_hex::<20>(&record.start_head_hex, "startHead")?;
    let end:   [u8; 20] = parse_hex::<20>(&record.end_head_hex,   "endHead")?;
    let claim = ClaimParams {
        root_id: parse_hex::<32>(&m.root_id_hex, "rootId")?,
        repo_set_root: parse_hex::<32>(&m.repo_set_root_hex, "repoSetRoot")?,
        period_id: m.period_id,
        recipient: [0u8; 20],
        claim_index: 0,
        fixed_payout_amount_wei: 0,
        chain_id: 0,
        contract_address: [0u8; 20],
    };
    // Build a witness skeleton (no user signature) just to exercise the
    // DAG walk and find a candidate signed commit.
    let result = build_witness(ProveInputs {
        manifest: &m,
        repo_index: index,
        repo_path,
        claim,
        claim_signature_pem: String::new(),
        key_fingerprint_signature_pem: String::new(),
    });
    match result {
        Ok(w) => {
            println!("OK — DAG window has {} commits; signed commit at index {}", w.path.len(), w.claimed_index);
            let _ = (start, end);
        }
        Err(e) => {
            eprintln!("repo check failed: {e:#}");
            std::process::exit(1);
        }
    }
    Ok(())
}

fn cmd_prepare_claim(args: PrepareClaimArgs) -> Result<()> {
    let root_id = parse_hex::<32>(&args.root_id, "root_id")?;
    let recipient = parse_hex::<20>(&args.recipient, "recipient")?;
    let contract = parse_hex::<20>(&args.contract, "contract")?;
    let msg = build_claim_message(
        args.chain_id, contract, root_id, args.period_id, recipient,
        args.claim_index, fixed_payout_be(args.fixed_payout_wei),
    );
    std::fs::write(&args.out, &msg)
        .with_context(|| format!("writing claim message to {}", args.out.display()))?;
    std::fs::write(&args.key_fp_out, KEY_FP_MESSAGE)
        .with_context(|| format!("writing key-fp message to {}", args.key_fp_out.display()))?;
    println!("wrote {} ({} bytes)", args.out.display(), msg.len());
    println!("wrote {} ({} bytes)", args.key_fp_out.display(), KEY_FP_MESSAGE.len());
    println!();
    println!("Sign both files with the SAME SSH key:");
    println!("  ssh-keygen -Y sign -n zk-git-claim-v1 -f ~/.ssh/id_ed25519 {}", args.out.display());
    println!("  ssh-keygen -Y sign -n zk-git-key-fp-v1 -f ~/.ssh/id_ed25519 {}", args.key_fp_out.display());
    println!();
    println!("Then pass the .sig files to `zkgit prove --claim-sig ... --key-fp-sig ...`.");
    Ok(())
}

async fn cmd_prove(args: ProveArgs) -> Result<()> {
    let (manifest, manifest_bytes) =
        zkgit_host::manifest_io::load_manifest_with_bytes(&args.manifest)?;
    let claim = ClaimParams {
        root_id: parse_hex::<32>(&args.root_id, "root_id")?,
        repo_set_root: parse_hex::<32>(&manifest.repo_set_root_hex, "repoSetRoot")?,
        period_id: args.period_id,
        recipient: parse_hex::<20>(&args.recipient, "recipient")?,
        claim_index: args.claim_index,
        fixed_payout_amount_wei: args.fixed_payout_wei,
        chain_id: args.chain_id,
        contract_address: parse_hex::<20>(&args.contract, "contract")?,
    };
    let claim_signature_pem = std::fs::read_to_string(&args.claim_sig)
        .with_context(|| format!("reading claim signature {}", args.claim_sig.display()))?;
    let key_fingerprint_signature_pem = std::fs::read_to_string(&args.key_fp_sig)
        .with_context(|| format!("reading key-fp signature {}", args.key_fp_sig.display()))?;
    let witness = build_witness(ProveInputs {
        manifest: &manifest,
        repo_index: args.index,
        repo_path: &args.repo,
        claim: claim.clone(),
        claim_signature_pem,
        key_fingerprint_signature_pem,
    })?;

    // Sanity-check the witness in-host before paying for proving.
    let pv = zkgit_lib::verify::verify(&witness)
        .context("witness failed local verification — would also fail in zkVM")?;
    println!("local verify OK; nullifier = 0x{}", hex::encode(pv.nullifier.as_slice()));

    // On-chain preflight (saves a Groth16 prove if conditions are wrong).
    match (&args.rpc_url, args.skip_preflight) {
        (Some(url), false) => {
            use alloy_primitives::{B256, FixedBytes};
            use zkgit_host::preflight::{preflight, PreflightInputs};
            preflight(PreflightInputs {
                rpc_url: url,
                contract: zkgit_host::rpc::parse_address(&args.contract)?,
                root_id: B256::from(parse_hex::<32>(&args.root_id, "root_id")?),
                period_id: args.period_id,
                claim_index: args.claim_index,
                fixed_payout_wei: args.fixed_payout_wei,
                nullifier: FixedBytes::from(pv.nullifier.0),
                expected_repo_set_root: Some(
                    B256::from(parse_hex::<32>(&manifest.repo_set_root_hex, "repoSetRoot")?),
                ),
                local_manifest_bytes: Some(&manifest_bytes),
            }).await?;
            println!("preflight OK against {}", url);
        }
        (None, _) => println!("preflight skipped (no --rpc-url)"),
        (Some(_), true) => println!("preflight skipped (--skip-preflight)"),
    }

    let out = zkgit_host::prover::prove_groth16(&witness)?;
    let nullifier_bytes = pv.nullifier.0;
    let artifact = ClaimArtifact {
        root_id: args.root_id,
        period_id: args.period_id,
        recipient: args.recipient,
        claim_index: args.claim_index,
        fixed_payout_wei: args.fixed_payout_wei.to_string(),
        nullifier: format!("0x{}", hex::encode(nullifier_bytes)),
        public_values: format!("0x{}", hex::encode(&out.public_values)),
        proof: format!("0x{}", hex::encode(&out.proof_bytes)),
    };
    let json = serde_json::to_vec_pretty(&artifact)?;
    std::fs::write(&args.out, json)?;
    println!("wrote artifact {}", args.out.display());
    println!("vkey hash: 0x{}", hex::encode(out.vkey_hash));
    Ok(())
}

async fn cmd_submit(args: SubmitArgs) -> Result<()> {
    let raw = std::fs::read_to_string(&args.artifact)
        .with_context(|| format!("reading artifact {}", args.artifact.display()))?;
    let art: ClaimArtifact = serde_json::from_str(&raw).context("parsing artifact JSON")?;
    eprintln!("[submit] artifact: {}", args.artifact.display());
    eprintln!(
        "[submit]   rootId={}  periodId={}  claimIndex={}  recipient={}",
        art.root_id, art.period_id, art.claim_index, art.recipient
    );
    eprintln!(
        "[submit]   nullifier={}  payout_wei={}",
        art.nullifier, art.fixed_payout_wei
    );

    let key = std::env::var(&args.private_key_env)
        .with_context(|| format!("env var {} not set", args.private_key_env))?;

    let contract = zkgit_host::rpc::parse_address(&args.contract)?;
    let recipient = zkgit_host::rpc::parse_address(&art.recipient)?;
    let root_id = zkgit_host::rpc::parse_b256(&art.root_id)?;
    let nullifier = zkgit_host::rpc::parse_b256(&art.nullifier)?;
    let proof = zkgit_host::rpc::parse_hex_bytes(&art.proof)?;
    let pv = zkgit_host::rpc::parse_hex_bytes(&art.public_values)?;

    eprintln!("[submit] sending claim() to {} on {}", args.contract, args.rpc_url);
    let hash = zkgit_host::rpc::submit_claim(
        &args.rpc_url,
        contract,
        &key,
        root_id,
        art.period_id,
        recipient,
        art.claim_index,
        nullifier,
        proof,
        pv,
    ).await?;
    eprintln!("[submit] tx hash 0x{}", hex::encode(hash.0));
    println!("submitted: tx hash 0x{}", hex::encode(hash.0));
    Ok(())
}

async fn cmd_config(args: ConfigArgs) -> Result<()> {
    let contract = zkgit_host::rpc::parse_address(&args.contract)?;
    let root_id = match args.root_id.as_deref() {
        Some(s) => Some(zkgit_host::rpc::parse_b256(s)?),
        None => None,
    };
    let summary = zkgit_host::rpc::read_vault_state(
        &args.rpc_url, contract, args.period_id, root_id,
    ).await?;
    println!("ClaimVault @ {}", args.contract);
    println!("  moderator:        {}",  summary.moderator);
    println!("  claimsPaused:     {}",  summary.claims_paused);
    println!("  currentVerifier:  {}",  summary.current_verifier);
    println!("  programVKey:      0x{}", hex::encode(summary.program_vkey.0));
    println!("  vaultBalance:     {} wei", summary.vault_balance_wei);
    if let Some(p) = summary.period {
        println!("  periods[{}]:", p.id);
        println!("    start={}  end={}", p.start, p.end);
        println!("    fixedPayoutAmount={}  maxClaims={}  claimedCount={}  active={}  exists={}",
            p.fixed_payout_amount, p.max_claims, p.claimed_count, p.active, p.exists);
    }
    if let Some(r) = summary.root {
        println!("  repoRoots[0x{}]:", hex::encode(r.id.0));
        println!("    repoSetRoot=0x{}", hex::encode(r.repo_set_root.0));
        println!("    periodId={}  enabled={}  exists={}", r.period_id, r.enabled, r.exists);
        println!("    manifestUrl={:?}", r.manifest_url);
        println!("    manifestHash=0x{}", hex::encode(r.manifest_hash.0));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Manifest(ManifestCmd::Build { input, out }) => cmd_manifest_build(&input, &out),
        Cmd::Manifest(ManifestCmd::Verify { path, hash }) => cmd_manifest_verify(&path, &hash),
        Cmd::Repo(RepoCmd::Check { manifest, repo, index }) => cmd_repo_check(&manifest, &repo, index),
        Cmd::PrepareClaim(args) => cmd_prepare_claim(args),
        Cmd::Prove(args) => cmd_prove(args).await,
        Cmd::Submit(args) => cmd_submit(args).await,
        Cmd::Config(args) => cmd_config(args).await,
    }
}
