//! End-to-end verification routine called by the SP1 guest.
//!
//! The guest is essentially:
//!
//! ```ignore
//! let w: Witness = sp1_zkvm::io::read();
//! let pv = zkgit_lib::verify::verify(&w).expect("witness invalid");
//! sp1_zkvm::io::commit_slice(&alloy_sol_types::SolValue::abi_encode(&pv));
//! ```

use crate::{
    claim_msg::build_claim_message,
    constants::{KEY_FP_MESSAGE, MAX_DAG_PATH, SSH_NAMESPACE_CLAIM, SSH_NAMESPACE_GIT, SSH_NAMESPACE_KEY_FP},
    git_obj::{commit_oid, parse_commit, GitObjError},
    manifest::compute_leaf,
    merkle::verify_proof,
    nullifier,
    public_values::{self, PublicValuesStruct},
    ssh_sig::{self, SshSigError},
    witness::Witness,
};

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("DAG path empty")]
    EmptyPath,
    #[error("DAG path too long: {0} > {max}", max = MAX_DAG_PATH)]
    PathTooLong(usize),
    #[error("path[0] OID does not match endHead")]
    EndHeadMismatch,
    #[error("path[N-1] OID does not match startHead")]
    StartHeadMismatch,
    #[error("path[{i}] is not the first parent of path[{prev}]", prev = i.saturating_sub(1))]
    NotFirstParent { i: usize },
    #[error("claimedIndex out of range")]
    ClaimedIndexOutOfRange,
    #[error("claimed commit has no SSH signature")]
    ClaimedCommitUnsigned,
    #[error("commit signature verify failed: {0}")]
    BadCommitSignature(#[source] SshSigError),
    #[error("fresh claim signature verify failed: {0}")]
    BadClaimSignature(#[source] SshSigError),
    #[error("key-fingerprint signature verify failed: {0}")]
    BadKeyFingerprintSignature(#[source] SshSigError),
    #[error("fresh claim / commit / key-fingerprint signature pubkeys disagree")]
    PubkeyMismatch,
    #[error("repo merkle inclusion proof failed")]
    BadMerkleProof,
    #[error(transparent)]
    GitObj(#[from] GitObjError),
}

/// Run all checks. On success returns the public values that should be
/// committed by the guest.
pub fn verify(w: &Witness) -> Result<PublicValuesStruct, VerifyError> {
    // ---- DAG path checks ----
    if w.path.is_empty() {
        return Err(VerifyError::EmptyPath);
    }
    if w.path.len() > MAX_DAG_PATH {
        return Err(VerifyError::PathTooLong(w.path.len()));
    }
    if (w.claimed_index as usize) >= w.path.len() {
        return Err(VerifyError::ClaimedIndexOutOfRange);
    }

    // Pre-compute every OID and parent set.
    let mut oids: Vec<[u8; 20]> = Vec::with_capacity(w.path.len());
    let mut parsed: Vec<crate::git_obj::ParsedCommit> = Vec::with_capacity(w.path.len());
    for entry in &w.path {
        let oid = commit_oid(&entry.raw_commit);
        let p = parse_commit(&entry.raw_commit)?;
        oids.push(oid);
        parsed.push(p);
    }

    if oids[0] != w.end_head {
        return Err(VerifyError::EndHeadMismatch);
    }
    if oids[oids.len() - 1] != w.start_head {
        return Err(VerifyError::StartHeadMismatch);
    }

    // Strict first-parent ancestry: each path[i+1] must be the FIRST
    // parent of path[i]. v1 only supports default-branch first-parent
    // history; merge-side branches are out of scope (see
    // docs/PROTOCOL.md).
    for i in 1..oids.len() {
        let prev_parents = &parsed[i - 1].parents;
        if prev_parents.first() != Some(&oids[i]) {
            return Err(VerifyError::NotFirstParent { i });
        }
    }

    // ---- Claimed commit signature ----
    let claimed = &parsed[w.claimed_index as usize];
    let pem = claimed.ssh_signature_pem.as_deref().ok_or(VerifyError::ClaimedCommitUnsigned)?;
    let commit_pubkey = ssh_sig::verify_pem(pem, SSH_NAMESPACE_GIT, &claimed.payload_without_signature)
        .map_err(VerifyError::BadCommitSignature)?;

    // ---- Fresh claim signature (same key, different namespace) ----
    let mut fpa_be = [0u8; 32];
    let amount_be = w.claim.fixed_payout_amount_wei.to_be_bytes(); // 16 bytes
    fpa_be[16..].copy_from_slice(&amount_be);
    let claim_message = build_claim_message(
        w.claim.chain_id,
        w.claim.contract_address,
        w.claim.root_id,
        w.claim.period_id,
        w.claim.recipient,
        w.claim.claim_index,
        fpa_be,
    );
    let claim_pubkey = ssh_sig::verify_pem(&w.claim_signature_pem, SSH_NAMESPACE_CLAIM, &claim_message)
        .map_err(VerifyError::BadClaimSignature)?;
    if commit_pubkey != claim_pubkey {
        return Err(VerifyError::PubkeyMismatch);
    }

    // ---- Key-fingerprint signature (deterministic per key) ----
    // The contributor signs a fixed message; Ed25519 determinism makes the
    // resulting 64-byte signature a per-key secret that observers cannot
    // brute-force from public commit data.
    let (kfp_pubkey, kfp_sig_bytes) = ssh_sig::verify_pem_extended(
        &w.key_fingerprint_signature_pem,
        SSH_NAMESPACE_KEY_FP,
        KEY_FP_MESSAGE,
    ).map_err(VerifyError::BadKeyFingerprintSignature)?;
    if kfp_pubkey != commit_pubkey {
        return Err(VerifyError::PubkeyMismatch);
    }
    let key_id = nullifier::key_id_from_fp_sig(&kfp_sig_bytes);

    // ---- Merkle inclusion of the repo record ----
    let leaf = compute_leaf(
        &w.repo_id_hash,
        &w.branch_name_hash,
        &w.start_head,
        &w.end_head,
        &w.repo_salt,
        &w.rules_hash,
    );
    if !verify_proof(leaf, &w.merkle_proof, w.claim.repo_set_root) {
        return Err(VerifyError::BadMerkleProof);
    }

    // ---- Nullifier ----
    let null = nullifier::nullifier(
        &key_id,
        &w.repo_id_hash,
        w.claim.period_id,
        w.claim.claim_index,
        &w.claim.contract_address,
        w.claim.chain_id,
    );

    // ---- Build public values ----
    Ok(public_values::build(
        w.claim.root_id,
        w.claim.repo_set_root,
        w.claim.period_id,
        w.claim.recipient,
        w.claim.claim_index,
        w.claim.fixed_payout_amount_wei,
        null,
        w.claim.chain_id,
        w.claim.contract_address,
    ))
}
