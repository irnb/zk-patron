//! Persist the deterministic e2e fixture to disk so a reader can inspect:
//!
//! ```text
//! <out>/
//!   metadata.json                    seed, branch, oids, repo_id_hash, leaf
//!   signing-key.ed25519              OpenSSH-format private key (the contributor)
//!   signing-key.ed25519.pub          OpenSSH-format public key
//!   commits/start.raw                raw bytes of the start commit object
//!   commits/mid.raw                  raw bytes of the mid (signed) commit
//!   commits/end.raw                  raw bytes of the end commit object
//!   claim-message.bin                exact bytes the contributor signs (claim sig)
//!   claim-signature.pem              PEM SSHSIG over claim-message.bin
//!   key-fp-message.bin               fixed bytes the contributor signs (per-key fp)
//!   key-fp-signature.pem             PEM SSHSIG over key-fp-message.bin
//!   repo/                            real Git repo with the three commits, branch=main
//!     .git/...
//! ```
//!
//! Output is intentionally *un-redacted* — this is a fixture, not real
//! user data. Contributors running `zkgit prove` against their own repos
//! never expose their private key on disk.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use git2::{ObjectType, Repository};
use ssh_key::{
    private::{Ed25519Keypair as SshEd25519Keypair, Ed25519PrivateKey, PrivateKey},
    public::Ed25519PublicKey,
    LineEnding,
};

use crate::fixture::BuiltFixture;
use zkgit_lib::git_obj::commit_oid;

pub fn dump(fixture: &BuiltFixture, out: &Path) -> Result<()> {
    fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;

    // ---- 1. metadata.json ----
    let metadata = serde_json::json!({
        "seed_hex": format!("0x{}", hex::encode(fixture.signing_key.to_bytes())),
        "ed25519_public_key_hex": format!("0x{}", hex::encode(fixture.signing_key.verifying_key().to_bytes())),
        "canonical_url": "https://github.com/example/sample",
        "branch": "main",
        "start_oid":  hex::encode(fixture.witness.start_head),
        "end_oid":    hex::encode(fixture.witness.end_head),
        "mid_oid":    hex::encode(commit_oid(&fixture.witness.path[fixture.witness.claimed_index as usize].raw_commit)),
        "repo_id_hash":  format!("0x{}", hex::encode(fixture.repo_id_hash_value)),
        "repo_set_root": format!("0x{}", hex::encode(fixture.leaf)),
        "claimed_index": fixture.witness.claimed_index,
        "max_dag_path":  fixture.witness.path.len(),
    });
    fs::write(out.join("metadata.json"), serde_json::to_vec_pretty(&metadata)?)?;

    // ---- 2. SSH private + public key in OpenSSH format ----
    let seed: [u8; 32] = fixture.signing_key.to_bytes();
    let pubkey: [u8; 32] = fixture.signing_key.verifying_key().to_bytes();

    let ssh_kp = SshEd25519Keypair {
        public: Ed25519PublicKey(pubkey),
        private: Ed25519PrivateKey::from_bytes(&seed),
    };
    let private_key = PrivateKey::new(ssh_kp.into(), "zkgit-fixture")?;
    let openssh = private_key.to_openssh(LineEnding::LF)?;
    fs::write(out.join("signing-key.ed25519"), openssh.as_bytes())?;
    {
        // chmod 0o600 so ssh tools accept it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(out.join("signing-key.ed25519"))?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(out.join("signing-key.ed25519"), perms)?;
        }
    }

    let public_key = private_key.public_key();
    // `to_openssh()` already emits `ssh-ed25519 <base64> <comment>`, no need
    // to append the comment again.
    let openssh_pub = public_key.to_openssh()?;
    fs::write(out.join("signing-key.ed25519.pub"), format!("{openssh_pub}\n"))?;

    // ---- 3. raw commit objects ----
    fs::create_dir_all(out.join("commits"))?;
    fs::write(out.join("commits/end.raw"),   &fixture.witness.path[0].raw_commit)?;
    fs::write(out.join("commits/mid.raw"),   &fixture.witness.path[fixture.witness.claimed_index as usize].raw_commit)?;
    fs::write(out.join("commits/start.raw"), &fixture.witness.path[fixture.witness.path.len() - 1].raw_commit)?;

    // ---- 4. messages + PEM signatures ----
    let claim_msg = build_claim_msg(fixture);
    fs::write(out.join("claim-message.bin"), &claim_msg)?;
    fs::write(out.join("claim-signature.pem"), fixture.witness.claim_signature_pem.as_bytes())?;
    fs::write(out.join("key-fp-message.bin"), zkgit_lib::constants::KEY_FP_MESSAGE)?;
    fs::write(out.join("key-fp-signature.pem"), fixture.witness.key_fingerprint_signature_pem.as_bytes())?;

    // ---- 5. real Git repo with the three commits ----
    write_git_repo(fixture, &out.join("repo"))?;

    Ok(())
}

fn build_claim_msg(f: &BuiltFixture) -> Vec<u8> {
    use zkgit_lib::claim_msg::build_claim_message;
    let mut payout_be = [0u8; 32];
    payout_be[16..].copy_from_slice(&f.witness.claim.fixed_payout_amount_wei.to_be_bytes());
    build_claim_message(
        f.witness.claim.chain_id,
        f.witness.claim.contract_address,
        f.witness.claim.root_id,
        f.witness.claim.period_id,
        f.witness.claim.recipient,
        f.witness.claim.claim_index,
        payout_be,
    )
}

/// Construct an actual Git repo at `path` whose default branch
/// (`refs/heads/main`) points to the fixture's `end_head`. Each commit is
/// written via the object database from its raw bytes — Git assigns the
/// same SHA-1 it would have computed itself, so the on-disk OIDs equal
/// the witness OIDs.
fn write_git_repo(f: &BuiltFixture, path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_dir_all(path)?;
    }
    fs::create_dir_all(path)?;
    let repo = Repository::init(path)?;
    let odb = repo.odb()?;

    // Write the empty tree (Git universal constant).
    let empty_tree_bytes: Vec<u8> = Vec::new();
    let _tree_oid = odb.write(ObjectType::Tree, &empty_tree_bytes)?;

    // Write commits in chronological order: start, mid, end.
    for entry in f.witness.path.iter().rev() {
        let raw = &entry.raw_commit;
        let written = odb.write(ObjectType::Commit, raw)?;
        let expected = git2::Oid::from_bytes(&commit_oid(raw))?;
        anyhow::ensure!(
            written == expected,
            "git2 wrote commit with OID {written}, expected {expected} — internal mismatch",
        );
    }

    // Point refs/heads/main at end_head.
    let head_oid = git2::Oid::from_bytes(&f.witness.end_head)?;
    repo.reference("refs/heads/main", head_oid, true, "init zkgit fixture")?;
    repo.set_head("refs/heads/main")?;

    Ok(())
}
