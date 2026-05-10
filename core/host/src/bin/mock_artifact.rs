//! Build a fake claim artifact (for e2e testing against MockSP1Verifier).
//!
//! Computes the nullifier the same way the SP1 guest would, ABI-encodes the
//! public values, and emits the artifact JSON `zkgit submit` expects. The
//! "proof" is just user-supplied bytes (the e2e script will register the
//! pair `(publicValues, proofBytes)` as valid in the MockSP1Verifier so the
//! contract accepts it).
//!
//! NOT for production. Real claims must come out of `zkgit prove`.

use anyhow::{Context, Result};
use clap::Parser;
use zkgit_lib::{nullifier::nullifier, public_values};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long)] root_id: String,
    #[arg(long)] repo_set_root: String,
    #[arg(long)] period_id: u64,
    #[arg(long)] recipient: String,
    #[arg(long)] claim_index: u64,
    #[arg(long)] fixed_payout_wei: u128,
    #[arg(long)] chain_id: u64,
    #[arg(long)] contract: String,
    /// 32-byte hex stand-in for the hidden `key_id`
    /// (= keccak(HASH_DOMAIN_KEY_ID || raw_ed25519_key_fp_signature)).
    #[arg(long)] hidden_key_id: String,
    /// 32-byte hex stand-in for keccak(HASH_DOMAIN_REPO_ID || canonicalUrl).
    #[arg(long)] repo_id_hash: String,
    /// Hex-encoded proof bytes (whatever you'll register with the mock).
    #[arg(long)] proof_hex: String,
    #[arg(long)] out: std::path::PathBuf,
}

fn parse_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N]> {
    let stripped = s.trim_start_matches("0x");
    let bytes = hex::decode(stripped).with_context(|| format!("decoding {field}"))?;
    bytes.try_into().map_err(|_| anyhow::anyhow!("{field} must be {N} bytes"))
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

fn main() -> Result<()> {
    let args = Args::parse();
    let root_id = parse_hex::<32>(&args.root_id, "root_id")?;
    let repo_set_root = parse_hex::<32>(&args.repo_set_root, "repo_set_root")?;
    let recipient = parse_hex::<20>(&args.recipient, "recipient")?;
    let contract = parse_hex::<20>(&args.contract, "contract")?;
    let hidden_key_id = parse_hex::<32>(&args.hidden_key_id, "hidden_key_id")?;
    let repo_id_hash = parse_hex::<32>(&args.repo_id_hash, "repo_id_hash")?;
    let proof_bytes = hex::decode(args.proof_hex.trim_start_matches("0x"))
        .context("decoding proof_hex")?;

    let null = nullifier(
        &hidden_key_id,
        &repo_id_hash,
        args.period_id,
        args.claim_index,
        &contract,
        args.chain_id,
    );

    let pv = public_values::build(
        root_id, repo_set_root, args.period_id, recipient, args.claim_index,
        args.fixed_payout_wei, null, args.chain_id, contract,
    );
    let pv_bytes = alloy_sol_types::SolValue::abi_encode(&pv);

    let artifact = ClaimArtifact {
        root_id: format!("0x{}", hex::encode(root_id)),
        period_id: args.period_id,
        recipient: format!("0x{}", hex::encode(recipient)),
        claim_index: args.claim_index,
        fixed_payout_wei: args.fixed_payout_wei.to_string(),
        nullifier: format!("0x{}", hex::encode(null)),
        public_values: format!("0x{}", hex::encode(&pv_bytes)),
        proof: format!("0x{}", hex::encode(&proof_bytes)),
    };
    let json = serde_json::to_vec_pretty(&artifact)?;
    std::fs::write(&args.out, json)?;
    println!("wrote {}", args.out.display());
    println!("nullifier 0x{}", hex::encode(null));
    println!("publicValues 0x{}", hex::encode(&pv_bytes));
    Ok(())
}
