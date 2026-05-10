//! Build the SP1 [`Witness`] from a local Git clone and a manifest entry.
//!
//! Walks the linear DAG from `endHead` along the **first parent** chain
//! until it reaches `startHead`, then locates an SSH-Ed25519-signed commit
//! in that range. Strict-window only — branch sneak-ins on the trunk are
//! rejected.
//!
//! **PR-merge-commit dive (v1.1):** if no signed commit is found on the
//! trunk first-parent chain, we fall back to scanning the trunk for merge
//! commits and walking first-parent inside the PR branch (from
//! `parents[1]` of each merge) for up to `MAX_DAG_PATH` commits, looking
//! for a commit signed by the claimant's key. The dive is recorded as
//! `Witness::merge_dive`. This makes contributors whose PRs landed via
//! `git merge --no-ff` eligible. Squash and rebase merges remain out of
//! scope because they destroy the original commit signature.

use std::collections::HashMap;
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
    witness::{ClaimParams, DagEntry, MergeDive, Witness},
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

    // First try the trunk first-parent chain.
    let trunk_signed = try_pick_signed_commit(&path_entries, claimant_pubkey.as_ref())?;

    let (claimed_index, merge_dive) = match trunk_signed {
        Some(idx) => (idx as u32, None),
        None => {
            // Fall back: dive into PR-branch ancestors via parents[1] of any
            // merge commits on the trunk.
            let dive = find_merge_dive(&repo, &path_entries, claimant_pubkey.as_ref())?;
            match dive {
                Some(d) => (0u32, Some(d)),
                None => {
                    if claimant_pubkey.is_some() {
                        bail!(
                            "DAG window has no signed commit by the claimant key on the trunk \
                             first-parent chain or behind any one-hop PR-merge-commit dive"
                        );
                    } else {
                        bail!(
                            "no SSH-Ed25519 signed commit found in the DAG window or behind any \
                             one-hop PR-merge-commit dive"
                        );
                    }
                }
            }
        }
    };

    Ok(Witness {
        repo_id_hash: repo_id,
        branch_name_hash: branch_hash,
        start_head,
        end_head,
        repo_salt,
        rules_hash,
        merkle_proof,
        path: path_entries,
        claimed_index,
        merge_dive,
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

/// Find an SSH-signed commit in the path that matches `expected_pubkey`
/// (or any signed commit if `expected_pubkey` is `None`). Returns
/// `Ok(None)` instead of an error when nothing matches — the caller may
/// still try the merge-dive fallback.
fn try_pick_signed_commit(
    path: &[DagEntry],
    expected_pubkey: Option<&[u8; 32]>,
) -> Result<Option<usize>> {
    for (i, entry) in path.iter().enumerate() {
        let parsed = parse_commit(&entry.raw_commit)?;
        let Some(pem) = parsed.ssh_signature_pem.as_deref() else { continue };
        let Ok(pk) = ssh_sig::verify_pem(pem, SSH_NAMESPACE_GIT, &parsed.payload_without_signature) else { continue };
        match expected_pubkey {
            Some(expected) if &pk != expected => continue,
            _ => return Ok(Some(i)),
        }
    }
    Ok(None)
}

/// For each merge commit on the trunk path (`parents.len() >= 2`), walk
/// first-parent inside the PR branch starting from `parents[1]` until it
/// rejoins the trunk at the merge-base, or up to `MAX_DAG_PATH` commits.
/// If any of those commits is SSH-signed by `expected_pubkey`, return a
/// `MergeDive` describing the path. Returns `Ok(None)` when no dive
/// yields a match.
///
/// The branch walk STOPS at the first trunk-OID it encounters: that
/// trunk commit is the merge-base, recorded as `trunk_join_index`. The
/// returned `branch_path` is exclusive of that merge-base — it covers
/// only the commits introduced by the PR (between the merge-base and
/// the PR-tip). This bounds the eligible signed-commit set to fresh PR
/// contributions and prevents an attacker from walking past the
/// merge-base into the trunk's pre-PR history.
fn find_merge_dive(
    repo: &Repository,
    trunk_path: &[DagEntry],
    expected_pubkey: Option<&[u8; 32]>,
) -> Result<Option<MergeDive>> {
    // Build the trunk OID -> trunk-path index map once.
    let mut trunk_oid_to_index: HashMap<[u8; 20], u32> = HashMap::with_capacity(trunk_path.len());
    for (i, entry) in trunk_path.iter().enumerate() {
        trunk_oid_to_index.insert(commit_oid(&entry.raw_commit), i as u32);
    }

    for (i, entry) in trunk_path.iter().enumerate() {
        let parsed = parse_commit(&entry.raw_commit)?;
        if parsed.parents.len() < 2 {
            continue;
        }
        let pr_tip = parsed.parents[1];
        let (branch_path, trunk_join_index) =
            match walk_branch_to_trunk(repo, pr_tip, MAX_DAG_PATH, &trunk_oid_to_index)? {
                Some(p) => p,
                None => continue,
            };
        // The trunk-join must be strictly older than the merge on the
        // trunk path (trunk index strictly greater than merge_index).
        // Otherwise this isn't a valid PR-merge — skip and try the next
        // merge commit.
        if trunk_join_index <= i as u32 {
            continue;
        }
        if let Some(signed) = try_pick_signed_commit(&branch_path, expected_pubkey)? {
            return Ok(Some(MergeDive {
                merge_index: i as u32,
                branch_path,
                signed_index: signed as u32,
                trunk_join_index,
            }));
        }
    }
    Ok(None)
}

/// Walk first-parent ancestry inside a PR branch starting at `start_oid`
/// until either we hit a commit that lives on the trunk (the merge-base)
/// or `max_len` commits, whichever comes first. Returns
/// `Ok(Some((branch_path, trunk_join_index)))` where `branch_path`
/// EXCLUDES the trunk-base commit (it is purely PR-introduced commits).
///
/// Returns `Ok(None)` when:
/// - traversal errors out (e.g. force-pushed branch no longer reachable),
/// - we hit `max_len` without joining the trunk,
/// - we hit a parentless root commit without joining the trunk,
/// - the very first commit (`start_oid`) is already on the trunk
///   (degenerate PR with zero PR-introduced commits).
fn walk_branch_to_trunk(
    repo: &Repository,
    start_oid: [u8; 20],
    max_len: usize,
    trunk_oid_to_index: &HashMap<[u8; 20], u32>,
) -> Result<Option<(Vec<DagEntry>, u32)>> {
    let mut path = Vec::new();
    let mut current = start_oid;
    for _ in 0..max_len {
        // If `current` is on the trunk, we've reached the merge-base.
        // Path so far is the PR-introduced commits; the trunk index is
        // recorded as `trunk_join_index`.
        if let Some(&idx) = trunk_oid_to_index.get(&current) {
            // Empty path means the PR-tip itself was on the trunk,
            // i.e. the merge had its second parent on the trunk —
            // degenerate (PR with zero commits). Reject.
            if path.is_empty() {
                return Ok(None);
            }
            return Ok(Some((path, idx)));
        }
        let oid = match git2::Oid::from_bytes(&current) {
            Ok(o) => o,
            Err(_) => return Ok(None),
        };
        let raw = match raw_object_bytes(repo, oid) {
            Ok(r) => r,
            Err(_) => return Ok(None),
        };
        let recomputed = commit_oid(&raw);
        if recomputed != current {
            return Ok(None);
        }
        let parsed = match parse_commit(&raw) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };
        path.push(DagEntry { raw_commit: raw });
        match parsed.parents.first() {
            Some(p) => current = *p,
            // Branch walk hit a root commit without joining the trunk.
            // No valid trunk-join; reject this dive.
            None => return Ok(None),
        }
    }
    // Hit the cap without joining the trunk; reject.
    Ok(None)
}

fn decode_hex_n<const N: usize>(field: &'static str, s: &str) -> Result<[u8; N]> {
    let stripped = s.trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(stripped).with_context(|| format!("hex decode {field}"))?;
    bytes.try_into().map_err(|_| anyhow!("{field} must be {N} bytes"))
}
