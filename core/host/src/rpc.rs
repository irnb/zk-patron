//! Alloy provider helpers used by `zkgit submit` and `zkgit config`.
//!
//! Kept thin so the CLI doesn't need to know which feature flags
//! `alloy-provider`/`alloy-signer-local` need to construct a wallet
//! provider — all of that wiring lives here.

use std::str::FromStr;

use alloy_network::{EthereumWallet, TransactionBuilder};
use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256};
use alloy_provider::{Provider, ProviderBuilder};
use alloy_rpc_types_eth::TransactionRequest;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use reqwest::Url;

use crate::contract::ClaimVault;

pub fn parse_address(s: &str) -> Result<Address> {
    Address::from_str(s).with_context(|| format!("parsing address {s}"))
}

pub fn parse_b256(s: &str) -> Result<B256> {
    let stripped = s.trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(stripped).with_context(|| format!("hex decode {s}"))?;
    if bytes.len() != 32 { anyhow::bail!("expected 32 bytes for {s}"); }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(B256::from(out))
}

pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let stripped = s.trim_start_matches("0x").trim_start_matches("0X");
    Ok(hex::decode(stripped)?)
}

/// Read view-only state from a deployed `ClaimVault`.
///
/// `period_id` and `root_id`, if provided, fetch the `periods(...)` and
/// `repoRoots(...)` mapping entries respectively.
pub struct VaultStateSummary {
    pub moderator: Address,
    pub claims_paused: bool,
    pub current_verifier: Address,
    pub program_vkey: B256,
    pub vault_balance_wei: U256,
    pub period: Option<PeriodView>,
    pub root: Option<RootView>,
}

pub struct PeriodView {
    pub id: u64,
    pub start: U256,
    pub end: U256,
    pub fixed_payout_amount: U256,
    pub max_claims: u64,
    pub claimed_count: u64,
    pub active: bool,
    pub exists: bool,
}

pub struct RootView {
    pub id: B256,
    pub repo_set_root: B256,
    pub period_id: U256,
    pub manifest_url: String,
    pub manifest_hash: B256,
    pub enabled: bool,
    pub exists: bool,
}

pub async fn read_vault_state(
    rpc_url: &str,
    contract: Address,
    period_id: Option<u64>,
    root_id: Option<B256>,
) -> Result<VaultStateSummary> {
    let url: Url = rpc_url.parse().context("parsing rpc url")?;
    let provider = ProviderBuilder::new().on_http(url);

    let vault = ClaimVault::new(contract, provider.clone());

    let moderator = vault.moderator().call().await?._0;
    let claims_paused = vault.claimsPaused().call().await?._0;
    let current_verifier = vault.currentVerifier().call().await?._0;
    let program_vkey = vault.programVKey().call().await?._0;
    let vault_balance_wei = vault.vaultBalance().call().await?._0;

    let period = if let Some(id) = period_id {
        let p = vault.periods(U256::from(id)).call().await?;
        Some(PeriodView {
            id,
            start: p.start,
            end: p.end,
            fixed_payout_amount: p.fixedPayoutAmount,
            max_claims: p.maxClaims,
            claimed_count: p.claimedCount,
            active: p.active,
            exists: p.exists,
        })
    } else {
        None
    };

    let root = if let Some(rid) = root_id {
        let r = vault.repoRoots(rid).call().await?;
        Some(RootView {
            id: rid,
            repo_set_root: r.repoSetRoot,
            period_id: r.periodId,
            manifest_url: r.manifestUrl,
            manifest_hash: r.manifestHash,
            enabled: r.enabled,
            exists: r.exists,
        })
    } else {
        None
    };

    Ok(VaultStateSummary {
        moderator,
        claims_paused,
        current_verifier,
        program_vkey,
        vault_balance_wei,
        period,
        root,
    })
}

/// Send a `claim(...)` transaction. Returns the tx hash.
#[allow(clippy::too_many_arguments)]
pub async fn submit_claim(
    rpc_url: &str,
    contract: Address,
    private_key_hex: &str,
    root_id: B256,
    period_id: u64,
    recipient: Address,
    claim_index: u64,
    nullifier: B256,
    proof_bytes: Vec<u8>,
    public_values: Vec<u8>,
) -> Result<B256> {
    let url: Url = rpc_url.parse().context("parsing rpc url")?;
    let signer: PrivateKeySigner = private_key_hex
        .trim_start_matches("0x")
        .parse()
        .context("parsing private key")?;
    let wallet = EthereumWallet::from(signer.clone());
    let provider = ProviderBuilder::new()
        .with_recommended_fillers()
        .wallet(wallet)
        .on_http(url);

    // Build the claim() calldata via the sol! bindings.
    let call = ClaimVault::claimCall {
        rootId: FixedBytes::from(root_id),
        periodId: U256::from(period_id),
        recipient,
        claimIndex: claim_index,
        nullifier: FixedBytes::from(nullifier),
        proofBytes: Bytes::from(proof_bytes),
        publicValues: Bytes::from(public_values),
    };
    let calldata = call.abi_encode();

    let tx = TransactionRequest::default()
        .with_to(contract)
        .with_input(calldata)
        .with_from(signer.address());

    let pending = provider.send_transaction(tx).await.context("sending claim tx")?;
    let tx_hash = *pending.tx_hash();
    let _receipt = pending.get_receipt().await.context("waiting for receipt")?;
    Ok(tx_hash)
}
