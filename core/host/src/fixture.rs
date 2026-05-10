//! Deterministic test fixture: programmatically constructs an SSH-Ed25519
//! signed Git commit graph and the matching `Witness` so we don't need an
//! external repo / `ssh-keygen` to exercise the prover.
//!
//! Used by:
//!   * `tests/sp1_execute.rs` (host→guest IPC smoke test)
//!   * `bin/prove_demo.rs`    (real Groth16 proof generation)

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha512};

use zkgit_lib::{
    canonical::repo_id_hash,
    claim_msg::build_claim_message,
    constants::{
        HASH_DOMAIN_REPO_LEAF, KEY_FP_MESSAGE, SSH_KEY_TYPE_ED25519, SSH_NAMESPACE_CLAIM,
        SSH_NAMESPACE_GIT, SSH_NAMESPACE_KEY_FP, SSH_SIG_HASH_ALG, SSH_SIG_MAGIC, SSH_SIG_VERSION,
    },
    git_obj::commit_oid,
    hashing::{keccak, keccak_many},
    witness::{ClaimParams, DagEntry, Witness},
};

/// All-in-one fixture builder. The default values mirror what the e2e shell
/// script uses (chain_id 31337, Anvil's first non-deployer address as
/// recipient, etc.) but every field is exposed so callers can override them
/// to match a deployed `ClaimVault`.
pub struct FixtureBuilder {
    pub key_seed: u8,
    pub canonical_url: String,
    pub branch: String,
    pub repo_salt: [u8; 32],
    pub rules_hash: [u8; 32],
    pub chain_id: u64,
    pub contract_address: [u8; 20],
    pub recipient: [u8; 20],
    pub claim_index: u64,
    pub period_id: u64,
    pub fixed_payout_amount_wei: u128,
    pub root_id: [u8; 32],
}

impl Default for FixtureBuilder {
    fn default() -> Self {
        Self {
            key_seed: 0xA1,
            canonical_url: "https://github.com/example/sample".into(),
            branch: "main".into(),
            repo_salt: [0xa1; 32],
            rules_hash: [0xc1; 32],
            chain_id: 31337,
            contract_address: [0xab; 20],
            recipient: [0xbe; 20],
            claim_index: 0,
            period_id: 7,
            fixed_payout_amount_wei: 500_000_000_000_000_000,
            root_id: [0x10; 32],
        }
    }
}

pub struct BuiltFixture {
    pub witness: Witness,
    /// The hidden Ed25519 signing key — exposed here so callers (e.g. the
    /// `prove-demo` bin) can echo the corresponding repo-set root, leaf,
    /// and `repoIdHash` values into a deploy script.
    pub signing_key: SigningKey,
    pub leaf: [u8; 32],
    pub repo_id_hash_value: [u8; 32],
}

impl FixtureBuilder {
    pub fn build(self) -> BuiltFixture {
        let key = SigningKey::from_bytes(&[self.key_seed; 32]);

        // ---- commit graph: start <- mid (signed) <- end ----
        let tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        let start_raw = build_payload(tree, &[],
            "Alice <a@example.com> 1700000000 +0000",
            "Alice <a@example.com> 1700000000 +0000",
            "start");
        let start_oid = commit_oid(&start_raw);
        let start_oid_hex = hex::encode(start_oid);

        let mid_raw = build_signed_commit(tree, &[&start_oid_hex],
            "Alice <a@example.com> 1700000100 +0000",
            "Alice <a@example.com> 1700000100 +0000",
            "mid (signed)", &key);
        let mid_oid = commit_oid(&mid_raw);
        let mid_oid_hex = hex::encode(mid_oid);

        let end_raw = build_payload(tree, &[&mid_oid_hex],
            "Alice <a@example.com> 1700000200 +0000",
            "Alice <a@example.com> 1700000200 +0000",
            "end");
        let end_oid = commit_oid(&end_raw);

        let repo_id = repo_id_hash(&self.canonical_url);
        let branch_hash = keccak(self.branch.as_bytes());
        let leaf = keccak_many(&[
            HASH_DOMAIN_REPO_LEAF,
            &repo_id,
            &branch_hash,
            &start_oid,
            &end_oid,
            &self.repo_salt,
            &self.rules_hash,
        ]);

        // single-leaf manifest: root == leaf, proof empty.
        let merkle_proof: Vec<[u8; 32]> = vec![];

        let mut payout_be = [0u8; 32];
        payout_be[16..].copy_from_slice(&self.fixed_payout_amount_wei.to_be_bytes());

        let claim_msg = build_claim_message(
            self.chain_id, self.contract_address, self.root_id, self.period_id,
            self.recipient, self.claim_index, payout_be,
        );
        let claim_sig_pem = make_ssh_sig_pem(&key, SSH_NAMESPACE_CLAIM, &claim_msg);
        let key_fp_pem = make_ssh_sig_pem(&key, SSH_NAMESPACE_KEY_FP, KEY_FP_MESSAGE);

        let witness = Witness {
            repo_id_hash: repo_id,
            branch_name_hash: branch_hash,
            start_head: start_oid,
            end_head: end_oid,
            repo_salt: self.repo_salt,
            rules_hash: self.rules_hash,
            merkle_proof,
            path: vec![
                DagEntry { raw_commit: end_raw },
                DagEntry { raw_commit: mid_raw },
                DagEntry { raw_commit: start_raw },
            ],
            claimed_index: 1,
            merge_dive: None,
            claim_signature_pem: claim_sig_pem,
            key_fingerprint_signature_pem: key_fp_pem,
            claim: ClaimParams {
                root_id: self.root_id,
                repo_set_root: leaf,
                period_id: self.period_id,
                recipient: self.recipient,
                claim_index: self.claim_index,
                fixed_payout_amount_wei: self.fixed_payout_amount_wei,
                chain_id: self.chain_id,
                contract_address: self.contract_address,
            },
        };

        BuiltFixture {
            witness,
            signing_key: key,
            leaf,
            repo_id_hash_value: repo_id,
        }
    }
}

// ---------------- low-level helpers ----------------

fn ssh_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn signed_data_blob(namespace: &str, hash_alg: &str, msg_hash: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SSH_SIG_MAGIC);
    ssh_string(&mut out, namespace.as_bytes());
    ssh_string(&mut out, &[]);
    ssh_string(&mut out, hash_alg.as_bytes());
    ssh_string(&mut out, msg_hash);
    out
}

pub fn make_ssh_sig_pem(key: &SigningKey, namespace: &str, message: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(message);
    let msg_hash = hasher.finalize();

    let signed = signed_data_blob(namespace, SSH_SIG_HASH_ALG, &msg_hash);
    let sig = key.sign(&signed);
    let sig_bytes: [u8; 64] = sig.to_bytes();
    let pk_bytes: [u8; 32] = key.verifying_key().to_bytes();

    let mut blob = Vec::new();
    blob.extend_from_slice(SSH_SIG_MAGIC);
    blob.extend_from_slice(&SSH_SIG_VERSION.to_be_bytes());
    let mut pk_wire = Vec::new();
    ssh_string(&mut pk_wire, SSH_KEY_TYPE_ED25519.as_bytes());
    ssh_string(&mut pk_wire, &pk_bytes);
    ssh_string(&mut blob, &pk_wire);
    ssh_string(&mut blob, namespace.as_bytes());
    ssh_string(&mut blob, &[]);
    ssh_string(&mut blob, SSH_SIG_HASH_ALG.as_bytes());
    let mut sig_wire = Vec::new();
    ssh_string(&mut sig_wire, SSH_KEY_TYPE_ED25519.as_bytes());
    ssh_string(&mut sig_wire, &sig_bytes);
    ssh_string(&mut blob, &sig_wire);

    let b64 = B64.encode(&blob);
    let mut pem = String::new();
    pem.push_str("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END SSH SIGNATURE-----\n");
    pem
}

fn build_payload(tree: &str, parents: &[&str], author: &str, committer: &str, msg: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("tree {tree}\n").as_bytes());
    for p in parents { out.extend_from_slice(format!("parent {p}\n").as_bytes()); }
    out.extend_from_slice(format!("author {author}\n").as_bytes());
    out.extend_from_slice(format!("committer {committer}\n").as_bytes());
    out.push(b'\n');
    out.extend_from_slice(msg.as_bytes());
    if !msg.ends_with('\n') { out.push(b'\n'); }
    out
}

fn build_signed_commit(tree: &str, parents: &[&str], author: &str, committer: &str, msg: &str, key: &SigningKey) -> Vec<u8> {
    let payload = build_payload(tree, parents, author, committer, msg);
    let pem = make_ssh_sig_pem(key, SSH_NAMESPACE_GIT, &payload);

    let mut out = Vec::new();
    out.extend_from_slice(format!("tree {tree}\n").as_bytes());
    for p in parents { out.extend_from_slice(format!("parent {p}\n").as_bytes()); }
    out.extend_from_slice(format!("author {author}\n").as_bytes());
    out.extend_from_slice(format!("committer {committer}\n").as_bytes());
    out.extend_from_slice(b"gpgsig ");
    let mut first = true;
    for line in pem.lines() {
        if first { first = false; } else { out.push(b' '); }
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(msg.as_bytes());
    if !msg.ends_with('\n') { out.push(b'\n'); }
    out
}
