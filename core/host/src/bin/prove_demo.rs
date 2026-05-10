//! Generate a real SP1 Groth16 proof against the deterministic e2e fixture.
//!
//! Inputs (CLI args): see `--help`.
//!
//! All structured progress lines come from THIS binary so they show up
//! verbatim in `scripts/runs/<TS>-<flavor>/log.txt` (no shell synthesis).

use std::path::PathBuf;
use std::time::Instant;

use alloy_primitives::{B256, FixedBytes};
use anyhow::{Context, Result};
use clap::Parser;

use zkgit_host::{
    fixture::FixtureBuilder,
    fixture_dump,
    preflight::{preflight, PreflightInputs},
    prover::prove_groth16,
    rpc::parse_address,
};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long)] recipient: String,
    #[arg(long)] contract: String,
    #[arg(long)] chain_id: u64,
    #[arg(long)] period_id: u64,
    #[arg(long)] claim_index: u64,
    #[arg(long)] fixed_payout_wei: u128,
    #[arg(long)] root_id: String,
    #[arg(long)] out: PathBuf,
    #[arg(long)] vkey_out: PathBuf,
    #[arg(long)] repo_set_root_out: PathBuf,
    /// Optional: RPC URL for on-chain preflight before proving.
    #[arg(long)] rpc_url: Option<String>,
    /// Skip the on-chain preflight even if `--rpc-url` is provided.
    #[arg(long, default_value_t = false)] skip_preflight: bool,
    /// Optional: dump fixture artifacts (signing key, repo, raw commits,
    /// signatures) into this directory.
    #[arg(long)] dump_fixture_dir: Option<PathBuf>,
}

fn parse_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N]> {
    let stripped = s.trim_start_matches("0x");
    let bytes = hex::decode(stripped).with_context(|| format!("decoding {field}"))?;
    bytes.try_into().map_err(|_| anyhow::anyhow!("{field} must be {N} bytes"))
}

fn step(tag: &str, msg: &str) {
    eprintln!("[{tag}] {msg}");
}

#[derive(serde::Serialize)]
struct ClaimArtifact {
    root_id: String,
    period_id: u64,
    recipient: String,
    claim_index: u64,
    fixed_payout_wei: String,
    nullifier: String,
    public_values: String,
    proof: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();

    let recipient = parse_hex::<20>(&args.recipient, "recipient")?;
    let contract = parse_hex::<20>(&args.contract, "contract")?;
    let root_id = parse_hex::<32>(&args.root_id, "root_id")?;

    step("witness", "building deterministic fixture");
    step("witness", &format!(
        "  chain_id={}  period_id={}  claim_index={}  payout_wei={}",
        args.chain_id, args.period_id, args.claim_index, args.fixed_payout_wei
    ));
    step("witness", &format!("  contract={}  recipient={}", args.contract, args.recipient));
    let fixture = FixtureBuilder {
        chain_id: args.chain_id,
        contract_address: contract,
        recipient,
        claim_index: args.claim_index,
        period_id: args.period_id,
        fixed_payout_amount_wei: args.fixed_payout_wei,
        root_id,
        ..Default::default()
    }.build();
    step("witness", &format!(
        "  ed25519 signing pubkey = 0x{}",
        hex::encode(fixture.signing_key.verifying_key().to_bytes())
    ));
    step("witness", &format!(
        "  DAG path: end={} <- mid (signed) <- start={}  (claimed_index={})",
        hex::encode(fixture.witness.end_head),
        hex::encode(fixture.witness.start_head),
        fixture.witness.claimed_index,
    ));
    step("witness", &format!("  repo_set_root = 0x{}", hex::encode(fixture.leaf)));

    if let Some(dir) = args.dump_fixture_dir.as_deref() {
        step("fixture-dump", &format!("writing fixture artifacts to {}", dir.display()));
        fixture_dump::dump(&fixture, dir)?;
        step("fixture-dump", "  - metadata.json, signing-key.ed25519(.pub), commits/{start,mid,end}.raw");
        step("fixture-dump", "  - claim-message.bin + claim-signature.pem, key-fp-message.bin + key-fp-signature.pem");
        step("fixture-dump", &format!("  - repo/ — real Git repo, branch=main, HEAD={}", hex::encode(fixture.witness.end_head)));
    }

    // Side-channel: write the leaf (== single-leaf repoSetRoot).
    std::fs::write(
        &args.repo_set_root_out,
        format!("0x{}\n", hex::encode(fixture.leaf)),
    ).with_context(|| format!("writing {}", args.repo_set_root_out.display()))?;

    step("verify", "running lib::verify::verify on the witness (host-side sanity check)");
    let pv = zkgit_lib::verify::verify(&fixture.witness)
        .context("witness failed local verification")?;
    let nullifier = pv.nullifier.0;
    step("verify", &format!("  OK; nullifier = 0x{}", hex::encode(nullifier)));

    match (&args.rpc_url, args.skip_preflight) {
        (Some(url), false) => {
            step("preflight", &format!("checking on-chain state via {url}"));
            preflight(PreflightInputs {
                rpc_url: url,
                contract: parse_address(&args.contract)?,
                root_id: B256::from(root_id),
                period_id: args.period_id,
                claim_index: args.claim_index,
                fixed_payout_wei: args.fixed_payout_wei,
                nullifier: FixedBytes::from(nullifier),
                expected_repo_set_root: Some(B256::from(fixture.leaf)),
                local_manifest_bytes: None,
            }).await?;
            step("preflight", "  OK — verifier set, period in window, root enabled, nullifier unused, vault funded");
        }
        (None, _) => step("preflight", "skipped (no --rpc-url)"),
        (Some(_), true) => step("preflight", "skipped (--skip-preflight)"),
    }

    step("prove", "kicking off SP1 Plonky3 STARK + gnark BN254 Groth16 proving (cpu)");
    let started = Instant::now();
    let out = prove_groth16(&fixture.witness)?;
    step("prove", &format!("  proving took {:.1?}", started.elapsed()));
    step("prove", &format!("  proof_bytes = {} bytes", out.proof_bytes.len()));
    step("prove", &format!("  public_values = {} bytes (ABI-encoded PublicValuesStruct)", out.public_values.len()));
    step("prove", &format!("  program vkey hash = 0x{}", hex::encode(out.vkey_hash)));

    std::fs::write(
        &args.vkey_out,
        format!("0x{}\n", hex::encode(out.vkey_hash)),
    ).with_context(|| format!("writing {}", args.vkey_out.display()))?;

    let artifact = ClaimArtifact {
        root_id: args.root_id,
        period_id: args.period_id,
        recipient: args.recipient,
        claim_index: args.claim_index,
        fixed_payout_wei: args.fixed_payout_wei.to_string(),
        nullifier: format!("0x{}", hex::encode(nullifier)),
        public_values: format!("0x{}", hex::encode(&out.public_values)),
        proof: format!("0x{}", hex::encode(&out.proof_bytes)),
    };
    let json = serde_json::to_vec_pretty(&artifact)?;
    std::fs::write(&args.out, json)?;
    step("artifact", &format!("wrote claim artifact -> {}", args.out.display()));
    Ok(())
}
