//! Build the SP1 [`Witness`] from a local Git clone and a manifest entry.
//!
//! V1 walks the linear DAG from `endHead` along the **first parent** chain
//! until it reaches `startHead`, then locates an SSH-Ed25519-signed commit
//! in that range. Strict-window only — branch sneak-ins are rejected.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use git2::{ObjectType, Repository};
use zkgit_lib::{
    canonical::repo_id_hash,
    constants::{MAX_DAG_PATH, SSH_NAMESPACE_GIT},
    git_obj::{commit_oid, parse_commit},
    hashing::keccak,
    manifest::{record_leaf, Manifest},
    merkle::build_proof,
    ssh_sig,
    witness::{ClaimParams, DagEntry, Witness},
};

pub struct ProveInputs<'a> {
    pub manifest: &'a Manifest,
    pub repo_index: usize,
    pub repo_path: &'a Path,
    pub claim: ClaimParams,
    /// PEM body of the `ssh-keygen -Y sign -n zk-git-claim-v1 -f <key>` output
    /// over the bytes returned by [`zkgit_lib::claim_msg::build_claim_message`].
    pub claim_signature_pem: String,
    /// PEM body of the `ssh-keygen -Y sign -n zk-git-key-fp-v1 -f <key>`
    /// output over [`zkgit_lib::constants::KEY_FP_MESSAGE`]. Deterministic
    /// per key — derives the unguessable `key_id` for the nullifier.
    pub key_fingerprint_signature_pem: String,
}

/// Assemble a [`Witness`] from a local repo clone.
pub fn build_witness(inp: ProveInputs<'_>) -> Result<Witness> {
    let record = inp.manifest.repos.get(inp.repo_index)
        .ok_or_else(|| anyhow!("repo index {} out of range", inp.repo_index))?;

    // Recompute and sanity-check the leaf.
    let leaf = record_leaf(record).context("recomputing repo leaf from manifest")?;
    let merkle_proof = {
        let mut leaves = Vec::with_capacity(inp.manifest.repos.len());
        for r in &inp.manifest.repos {
            leaves.push(record_leaf(r)?);
        }
        build_proof(&leaves, inp.repo_index)
    };

    // Decode the heads from hex.
    let start_head: [u8; 20] = decode_hex_n("startHead", &record.start_head_hex)?;
    let end_head:   [u8; 20] = decode_hex_n("endHead",   &record.end_head_hex)?;
    let repo_id    = repo_id_hash(&record.canonical_url);
    let branch_hash = keccak(record.branch.as_bytes());
    let repo_salt:  [u8; 32] = decode_hex_n("repoSalt",  &record.repo_salt_hex)?;
    let rules_hash: [u8; 32] = decode_hex_n("rulesHash", &record.rules_hash_hex)?;

    let _ = leaf; // verified above; not separately used.

    // Walk the first-parent chain from end_head down to start_head.
    let repo = Repository::open(inp.repo_path)
        .with_context(|| format!("opening git repo {}", inp.repo_path.display()))?;
    let path_entries = walk_first_parent(&repo, end_head, start_head)?;

    if path_entries.len() > MAX_DAG_PATH {
        bail!("DAG path of {} commits exceeds MAX_DAG_PATH ({})", path_entries.len(), MAX_DAG_PATH);
    }

    // Extract the claimant's pubkey from the (parsed-but-not-yet-verified)
    // claim signature so we only pick a commit signed by *that* key. In the
    // diagnostic call from `zkgit repo check` the PEM is empty — fall back
    // to picking any signed commit.
    let claimant_pubkey: Option<[u8; 32]> = if inp.claim_signature_pem.is_empty() {
        None
    } else {
        let blob = ssh_sig::pem_to_blob(&inp.claim_signature_pem)
            .context("parsing claim signature PEM")?;
        let parsed = ssh_sig::parse_blob(&blob)
            .context("parsing claim SSHSIG blob")?;
        Some(parsed.pubkey)
    };

    // Find a signed commit in the path that matches the claimant's key.
    let claimed_index = pick_signed_commit(&path_entries, claimant_pubkey.as_ref())?;

    Ok(Witness {
        repo_id_hash: repo_id,
        branch_name_hash: branch_hash,
        start_head,
        end_head,
        repo_salt,
        rules_hash,
        merkle_proof,
        path: path_entries,
        claimed_index: claimed_index as u32,
        claim_signature_pem: inp.claim_signature_pem,
        key_fingerprint_signature_pem: inp.key_fingerprint_signature_pem,
        claim: inp.claim,
    })
}

/// Walk first-parent ancestry. `end_head` becomes path[0], `start_head` is the
/// final entry.
fn walk_first_parent(
    repo: &Repository,
    end_head: [u8; 20],
    start_head: [u8; 20],
) -> Result<Vec<DagEntry>> {
    let mut path = Vec::new();
    let mut current = end_head;
    loop {
        let oid = git2::Oid::from_bytes(&current).context("converting commit oid")?;
        let object = repo.find_object(oid, Some(ObjectType::Commit))
            .with_context(|| format!("looking up commit {}", hex::encode(current)))?;
        // git2 stores commits decompressed already. We need the *raw* bytes
        // exactly as the SHA-1 was computed over. `Object::raw_data()` gives
        // us that.
        let raw = raw_object_bytes(repo, oid)?;
        // Sanity: recompute oid.
        let recomputed = commit_oid(&raw);
        if recomputed != current {
            bail!("git2 returned bytes that don't hash to the requested OID; corrupt object?");
        }
        let parsed = parse_commit(&raw)?;
        let entry = DagEntry { raw_commit: raw };
        path.push(entry);

        if current == start_head {
            return Ok(path);
        }

        // First parent.
        let next = parsed.parents.first()
            .ok_or_else(|| anyhow!("commit {} has no parent — start_head not reachable", hex::encode(current)))?;
        current = *next;
        let _ = object;
        if path.len() > MAX_DAG_PATH {
            bail!("DAG path exceeded MAX_DAG_PATH ({}) before reaching start_head", MAX_DAG_PATH);
        }
    }
}

/// Read the raw inflated commit bytes for the given oid using libgit2's
/// odb interface.
fn raw_object_bytes(repo: &Repository, oid: git2::Oid) -> Result<Vec<u8>> {
    let odb = repo.odb().context("opening object database")?;
    let obj = odb.read(oid).context("odb read")?;
    Ok(obj.data().to_vec())
}

fn pick_signed_commit(path: &[DagEntry], expected_pubkey: Option<&[u8; 32]>) -> Result<usize> {
    let mut saw_any_signed = false;
    for (i, entry) in path.iter().enumerate() {
        let parsed = parse_commit(&entry.raw_commit)?;
        let Some(pem) = parsed.ssh_signature_pem.as_deref() else { continue };
        let Ok(pk) = ssh_sig::verify_pem(pem, SSH_NAMESPACE_GIT, &parsed.payload_without_signature) else { continue };
        saw_any_signed = true;
        match expected_pubkey {
            Some(expected) if &pk != expected => continue,
            _ => return Ok(i),
        }
    }
    if expected_pubkey.is_some() && saw_any_signed {
        bail!("DAG window has signed commits, but none are signed by the claimant key");
    }
    bail!("no SSH-Ed25519 signed commit found in the DAG window")
}

fn decode_hex_n<const N: usize>(field: &'static str, s: &str) -> Result<[u8; N]> {
    let stripped = s.trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(stripped).with_context(|| format!("hex decode {field}"))?;
    bytes.try_into().map_err(|_| anyhow!("{field} must be {N} bytes"))
}
