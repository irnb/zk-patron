//! On-chain preflight for proving.
//!
//! Run before `prove_groth16(...)` to fail fast on conditions the contract
//! will reject anyway — saving the user a Groth16 proving run.
//!
//! Never trusted as a security check (the contract still enforces
//! everything in `claim()`); strictly a UX guard.

use std::str::FromStr;

use alloy_primitives::{Address, B256, U256};
use alloy_provider::{Provider, ProviderBuilder};
use anyhow::{bail, Context, Result};
use reqwest::Url;

use crate::contract::ClaimVault;
use zkgit_lib::hashing::keccak;

#[derive(Debug, Clone)]
pub struct PreflightInputs<'a> {
    pub rpc_url: &'a str,
    pub contract: Address,
    pub root_id: B256,
    pub period_id: u64,
    pub claim_index: u64,
    pub fixed_payout_wei: u128,
    pub nullifier: B256,
    /// Optional: when the caller has the local manifest, supplying its
    /// `repoSetRoot` lets us assert the on-chain root matches.
    pub expected_repo_set_root: Option<B256>,
    /// Optional: raw bytes of the on-disk manifest. We hash and compare to
    /// the on-chain `manifestHash` (skipped if the on-chain hash is zero).
    pub local_manifest_bytes: Option<&'a [u8]>,
}

pub async fn preflight(inp: PreflightInputs<'_>) -> Result<()> {
    let url: Url = inp.rpc_url.parse().context("parsing rpc url")?;
    let provider = ProviderBuilder::new().on_http(url);
    let vault = ClaimVault::new(inp.contract, provider.clone());

    // ---- 1. verifier set ----
    let verifier = vault.currentVerifier().call().await
        .context("read currentVerifier")?._0;
    if verifier == Address::ZERO {
        bail!("preflight: ClaimVault.currentVerifier == 0x0 (no verifier set)");
    }

    // ---- 2-4. period ----
    let p = vault.periods(U256::from(inp.period_id)).call().await
        .context("read periods")?;
    if !p.exists {
        bail!("preflight: period {} does not exist on chain", inp.period_id);
    }
    if !p.active {
        bail!("preflight: period {} is not active", inp.period_id);
    }
    let now_block = provider
        .get_block(
            alloy_rpc_types_eth::BlockId::latest(),
            alloy_rpc_types_eth::BlockTransactionsKind::Hashes,
        )
        .await
        .context("get latest block")?
        .ok_or_else(|| anyhow::anyhow!("no latest block"))?;
    let now = now_block.header.timestamp;
    if (now as u128) < (p.start.to::<u128>()) || (now as u128) > (p.end.to::<u128>()) {
        bail!(
            "preflight: block timestamp {} is outside period window [{}, {}]",
            now, p.start, p.end,
        );
    }
    if p.fixedPayoutAmount != U256::from(inp.fixed_payout_wei) {
        bail!(
            "preflight: --fixed-payout-wei={} does not match on-chain period.fixedPayoutAmount={}",
            inp.fixed_payout_wei, p.fixedPayoutAmount,
        );
    }
    if p.claimedCount >= p.maxClaims {
        bail!(
            "preflight: period.claimedCount={} has already reached period.maxClaims={}",
            p.claimedCount, p.maxClaims,
        );
    }

    // ---- 5. root ----
    let r = vault.repoRoots(inp.root_id).call().await.context("read repoRoots")?;
    if !r.exists {
        bail!("preflight: rootId {:#x} does not exist on chain", inp.root_id);
    }
    if !r.enabled {
        bail!("preflight: rootId {:#x} is disabled", inp.root_id);
    }
    if r.periodId != U256::from(inp.period_id) {
        bail!(
            "preflight: root.periodId={} != --period-id={}",
            r.periodId, inp.period_id,
        );
    }
    if let Some(expected) = inp.expected_repo_set_root {
        if r.repoSetRoot != expected {
            bail!(
                "preflight: local manifest repoSetRoot {:#x} != on-chain {:#x}",
                expected, r.repoSetRoot,
            );
        }
    }

    // ---- 6. nullifier unused ----
    let used = vault.isNullifierUsed(inp.nullifier).call().await
        .context("read isNullifierUsed")?._0;
    if used {
        bail!("preflight: nullifier {:#x} is already used on chain", inp.nullifier);
    }

    // ---- 7. vault balance ----
    let bal = vault.vaultBalance().call().await.context("read vaultBalance")?._0;
    if bal < U256::from(inp.fixed_payout_wei) {
        bail!(
            "preflight: vaultBalance={} wei < fixedPayout={} wei",
            bal, inp.fixed_payout_wei,
        );
    }

    // ---- 8. manifest hash (only if both sides are non-zero) ----
    if let Some(bytes) = inp.local_manifest_bytes {
        if r.manifestHash != B256::ZERO {
            let h = keccak(bytes);
            let h_b = B256::from(h);
            if h_b != r.manifestHash {
                bail!(
                    "preflight: keccak256(local manifest)={:#x} != on-chain manifestHash={:#x}",
                    h_b, r.manifestHash,
                );
            }
        }
    }

    Ok(())
}

/// Convenience parsers — same forms `zkgit submit` accepts.
pub fn parse_address(s: &str) -> Result<Address> {
    Address::from_str(s).with_context(|| format!("parsing address {s}"))
}

pub fn parse_b256(s: &str) -> Result<B256> {
    crate::rpc::parse_b256(s)
}
