//! End-to-end test of the verification pipeline with programmatically
//! constructed SSH-Ed25519 signed Git commits.
//!
//! No external tooling required — we build commit objects byte-by-byte and
//! sign them via `ed25519-dalek`, mirroring what `git commit -S` would
//! produce when configured with `gpg.format=ssh`.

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
    merkle::build_proof,
    verify::verify,
    witness::{ClaimParams, DagEntry, Witness},
};

// --- ssh signature construction helpers ---------------------------------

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

fn ssh_publickey_wire(pk: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    ssh_string(&mut out, SSH_KEY_TYPE_ED25519.as_bytes());
    ssh_string(&mut out, pk);
    out
}

fn ssh_signature_wire(sig: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::new();
    ssh_string(&mut out, SSH_KEY_TYPE_ED25519.as_bytes());
    ssh_string(&mut out, sig);
    out
}

/// Produce a PEM-armored SSH signature over `message` for `namespace`.
fn make_ssh_sig_pem(key: &SigningKey, namespace: &str, message: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(message);
    let msg_hash = hasher.finalize();

    let signed = signed_data_blob(namespace, SSH_SIG_HASH_ALG, &msg_hash);
    let sig = key.sign(&signed);
    let sig_bytes: [u8; 64] = sig.to_bytes();

    let pk_bytes: [u8; 32] = key.verifying_key().to_bytes();

    // Build the binary blob:
    //   "SSHSIG" || u32(version) || string(publickey) || string(namespace)
    //   || string(reserved) || string(hash_algorithm) || string(signature)
    let mut blob = Vec::new();
    blob.extend_from_slice(SSH_SIG_MAGIC);
    blob.extend_from_slice(&SSH_SIG_VERSION.to_be_bytes());
    let pk_wire = ssh_publickey_wire(&pk_bytes);
    ssh_string(&mut blob, &pk_wire);
    ssh_string(&mut blob, namespace.as_bytes());
    ssh_string(&mut blob, &[]);
    ssh_string(&mut blob, SSH_SIG_HASH_ALG.as_bytes());
    let sig_wire = ssh_signature_wire(&sig_bytes);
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

// --- commit construction -------------------------------------------------

struct CommitInput<'a> {
    tree_hex: &'a str,
    parents_hex: &'a [&'a str],
    author: &'a str,
    committer: &'a str,
    message: &'a str,
}

/// Build the unsigned (payload) bytes of a commit object.
fn build_payload(c: &CommitInput) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"tree ");
    out.extend_from_slice(c.tree_hex.as_bytes());
    out.push(b'\n');
    for p in c.parents_hex {
        out.extend_from_slice(b"parent ");
        out.extend_from_slice(p.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"author ");
    out.extend_from_slice(c.author.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"committer ");
    out.extend_from_slice(c.committer.as_bytes());
    out.push(b'\n');
    out.push(b'\n');
    out.extend_from_slice(c.message.as_bytes());
    if !c.message.ends_with('\n') { out.push(b'\n'); }
    out
}

/// Build a signed commit object: payload with a `gpgsig` header inserted
/// between `committer` and the blank line.
fn build_signed_commit(c: &CommitInput, key: &SigningKey) -> Vec<u8> {
    let payload = build_payload(c);
    let pem = make_ssh_sig_pem(key, SSH_NAMESPACE_GIT, &payload);

    // Re-assemble with the gpgsig header.
    let mut out = Vec::new();
    out.extend_from_slice(b"tree ");
    out.extend_from_slice(c.tree_hex.as_bytes());
    out.push(b'\n');
    for p in c.parents_hex {
        out.extend_from_slice(b"parent ");
        out.extend_from_slice(p.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"author ");
    out.extend_from_slice(c.author.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"committer ");
    out.extend_from_slice(c.committer.as_bytes());
    out.push(b'\n');

    out.extend_from_slice(b"gpgsig ");
    let mut first = true;
    for line in pem.lines() {
        if first { first = false; } else { out.push(b' '); }
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }

    out.push(b'\n');
    out.extend_from_slice(c.message.as_bytes());
    if !c.message.ends_with('\n') { out.push(b'\n'); }
    out
}

fn empty_tree_hex() -> &'static str {
    // The Git "empty tree" object id — well-known constant.
    "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
}

// --- the actual e2e test -------------------------------------------------

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn full_pipeline_succeeds() {
    let key = key_from_seed(0xA1);

    // start (no parent)
    let start_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[],
        author: "Alice <a@example.com> 1700000000 +0000",
        committer: "Alice <a@example.com> 1700000000 +0000",
        message: "start",
    });
    let start_oid = commit_oid(&start_raw);
    let start_oid_hex = hex::encode(start_oid);

    // mid (parent=start, SSH-signed)
    let mid_raw = build_signed_commit(
        &CommitInput {
            tree_hex: empty_tree_hex(),
            parents_hex: &[&start_oid_hex],
            author: "Alice <a@example.com> 1700000100 +0000",
            committer: "Alice <a@example.com> 1700000100 +0000",
            message: "mid (signed)",
        },
        &key,
    );
    let mid_oid = commit_oid(&mid_raw);
    let mid_oid_hex = hex::encode(mid_oid);

    // end (parent=mid, unsigned)
    let end_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[&mid_oid_hex],
        author: "Alice <a@example.com> 1700000200 +0000",
        committer: "Alice <a@example.com> 1700000200 +0000",
        message: "end",
    });
    let end_oid = commit_oid(&end_raw);

    // Repo record fields.
    let canonical_url = "https://github.com/example/sample";
    let repo_id = repo_id_hash(canonical_url);
    let branch = "main";
    let branch_hash = keccak(branch.as_bytes());
    let repo_salt = [0xa1u8; 32];
    let rules_hash = [0xc1u8; 32];

    let leaf = keccak_many(&[
        HASH_DOMAIN_REPO_LEAF,
        &repo_id,
        &branch_hash,
        &start_oid,
        &end_oid,
        &repo_salt,
        &rules_hash,
    ]);
    let merkle_proof = build_proof(&[leaf], 0);
    let repo_set_root = leaf; // single-leaf tree

    // Claim params + fresh signature.
    let chain_id: u64 = 31337;
    let contract_address = [0xab; 20];
    let recipient = [0xbe; 20];
    let claim_index: u64 = 0;
    let period_id: u64 = 7;
    let payout_wei: u128 = 500_000_000_000_000_000;
    let root_id = [0x10; 32];

    let mut payout_be = [0u8; 32];
    payout_be[16..].copy_from_slice(&payout_wei.to_be_bytes());

    let claim_msg = build_claim_message(
        chain_id, contract_address, root_id, period_id, recipient, claim_index, payout_be,
    );
    let claim_sig_pem = make_ssh_sig_pem(&key, SSH_NAMESPACE_CLAIM, &claim_msg);

    let witness = Witness {
        repo_id_hash: repo_id,
        branch_name_hash: branch_hash,
        start_head: start_oid,
        end_head: end_oid,
        repo_salt,
        rules_hash,
        merkle_proof,
        path: vec![
            DagEntry { raw_commit: end_raw },
            DagEntry { raw_commit: mid_raw },
            DagEntry { raw_commit: start_raw },
        ],
        claimed_index: 1,
        claim_signature_pem: claim_sig_pem,
        key_fingerprint_signature_pem: make_ssh_sig_pem(&key, SSH_NAMESPACE_KEY_FP, KEY_FP_MESSAGE),
        claim: ClaimParams {
            root_id,
            repo_set_root,
            period_id,
            recipient,
            claim_index,
            fixed_payout_amount_wei: payout_wei,
            chain_id,
            contract_address,
        },
    };

    let pv = verify(&witness).expect("e2e verify");
    assert_eq!(pv.recipient.0 .0, recipient);
    assert_eq!(pv.periodId.to_string(), period_id.to_string());
    assert_eq!(pv.claimIndex, claim_index);
}

#[test]
fn fails_on_wrong_key_for_claim_signature() {
    // Build the same witness as the happy path but sign the claim with a
    // *different* key.
    let commit_key = key_from_seed(0xA1);
    let other_key = key_from_seed(0xB2);

    let start_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[],
        author: "Alice <a@example.com> 1700000000 +0000",
        committer: "Alice <a@example.com> 1700000000 +0000",
        message: "start",
    });
    let start_oid = commit_oid(&start_raw);
    let start_oid_hex = hex::encode(start_oid);

    let mid_raw = build_signed_commit(
        &CommitInput {
            tree_hex: empty_tree_hex(),
            parents_hex: &[&start_oid_hex],
            author: "Alice <a@example.com> 1700000100 +0000",
            committer: "Alice <a@example.com> 1700000100 +0000",
            message: "mid (signed)",
        },
        &commit_key,
    );
    let mid_oid = commit_oid(&mid_raw);

    let canonical_url = "https://github.com/example/sample";
    let repo_id = repo_id_hash(canonical_url);
    let branch_hash = keccak(b"main");
    let repo_salt = [0xa1u8; 32];
    let rules_hash = [0xc1u8; 32];
    let leaf = keccak_many(&[
        HASH_DOMAIN_REPO_LEAF,
        &repo_id,
        &branch_hash,
        &start_oid,
        &mid_oid,
        &repo_salt,
        &rules_hash,
    ]);

    let chain_id: u64 = 31337;
    let contract_address = [0xab; 20];
    let recipient = [0xbe; 20];
    let claim_index: u64 = 0;
    let period_id: u64 = 7;
    let payout_wei: u128 = 1;
    let root_id = [0x10; 32];

    let mut payout_be = [0u8; 32];
    payout_be[16..].copy_from_slice(&payout_wei.to_be_bytes());

    let msg = build_claim_message(chain_id, contract_address, root_id, period_id, recipient, claim_index, payout_be);
    let bad_sig = make_ssh_sig_pem(&other_key, SSH_NAMESPACE_CLAIM, &msg);

    let witness = Witness {
        repo_id_hash: repo_id,
        branch_name_hash: branch_hash,
        start_head: start_oid,
        end_head: mid_oid,
        repo_salt,
        rules_hash,
        merkle_proof: vec![],
        path: vec![
            DagEntry { raw_commit: mid_raw },
            DagEntry { raw_commit: start_raw },
        ],
        claimed_index: 0,
        claim_signature_pem: bad_sig,
        // Use the *commit* key for the fingerprint so we deterministically
        // hit the claim-pubkey mismatch (not a fingerprint-pubkey mismatch).
        key_fingerprint_signature_pem: make_ssh_sig_pem(&commit_key, SSH_NAMESPACE_KEY_FP, KEY_FP_MESSAGE),
        claim: ClaimParams {
            root_id,
            repo_set_root: leaf,
            period_id,
            recipient,
            claim_index,
            fixed_payout_amount_wei: payout_wei,
            chain_id,
            contract_address,
        },
    };

    let err = verify(&witness).unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("pubkey mismatch") || s.contains("PubkeyMismatch") || s.contains("pubkey") || s.contains("disagree"), "unexpected error: {s}");
}

#[test]
fn fails_when_key_fingerprint_signature_uses_different_key() {
    // Commit signed by `commit_key`, claim signed by `commit_key`,
    // but the key-fingerprint signature is forged by `attacker_key`.
    // Guest must reject (PubkeyMismatch on the kfp leg).
    let commit_key = key_from_seed(0xA1);
    let attacker_key = key_from_seed(0xC3);

    let start_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[],
        author: "Alice <a@example.com> 1700000000 +0000",
        committer: "Alice <a@example.com> 1700000000 +0000",
        message: "start",
    });
    let start_oid = commit_oid(&start_raw);
    let start_oid_hex = hex::encode(start_oid);
    let mid_raw = build_signed_commit(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[&start_oid_hex],
        author: "Alice <a@example.com> 1700000100 +0000",
        committer: "Alice <a@example.com> 1700000100 +0000",
        message: "mid",
    }, &commit_key);
    let mid_oid = commit_oid(&mid_raw);

    let canonical = "https://github.com/example/sample";
    let repo_id = repo_id_hash(canonical);
    let branch_hash = keccak(b"main");
    let leaf = keccak_many(&[
        HASH_DOMAIN_REPO_LEAF, &repo_id, &branch_hash,
        &start_oid, &mid_oid, &[0xa1u8;32], &[0xc1u8;32],
    ]);

    let chain_id = 31337u64;
    let contract = [0xab; 20];
    let recipient = [0xbe; 20];
    let claim_index = 0u64;
    let period_id = 7u64;
    let payout: u128 = 1;
    let root_id = [0x10; 32];

    let mut payout_be = [0u8; 32];
    payout_be[16..].copy_from_slice(&payout.to_be_bytes());
    let claim_msg = build_claim_message(chain_id, contract, root_id, period_id, recipient, claim_index, payout_be);
    let claim_sig = make_ssh_sig_pem(&commit_key, SSH_NAMESPACE_CLAIM, &claim_msg);
    // Forge the kfp signature with the wrong key.
    let forged_kfp = make_ssh_sig_pem(&attacker_key, SSH_NAMESPACE_KEY_FP, KEY_FP_MESSAGE);

    let witness = Witness {
        repo_id_hash: repo_id,
        branch_name_hash: branch_hash,
        start_head: start_oid,
        end_head: mid_oid,
        repo_salt: [0xa1u8; 32],
        rules_hash: [0xc1u8; 32],
        merkle_proof: vec![],
        path: vec![
            DagEntry { raw_commit: mid_raw },
            DagEntry { raw_commit: start_raw },
        ],
        claimed_index: 0,
        claim_signature_pem: claim_sig,
        key_fingerprint_signature_pem: forged_kfp,
        claim: ClaimParams {
            root_id,
            repo_set_root: leaf,
            period_id,
            recipient,
            claim_index,
            fixed_payout_amount_wei: payout,
            chain_id,
            contract_address: contract,
        },
    };
    let err = verify(&witness).unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("disagree") || s.contains("PubkeyMismatch") || s.contains("pubkey"),
        "expected pubkey-mismatch on kfp leg, got: {s}");
}

#[test]
fn fails_when_path_goes_through_second_parent() {
    // Build:    start <- left <- mergeCommit
    //                     ^         |
    //                     |        first parent: rightHead
    //                  second parent of mergeCommit
    //
    // path[0]=mergeCommit, path[1]=left should fail because `left` is the
    // SECOND parent of mergeCommit, not the first.
    let key = key_from_seed(0xA1);
    let start_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[],
        author: "A <a@e.x> 1700000000 +0000",
        committer: "A <a@e.x> 1700000000 +0000",
        message: "start",
    });
    let start_oid = commit_oid(&start_raw);
    let start_hex = hex::encode(start_oid);
    let left_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[&start_hex],
        author: "A <a@e.x> 1700000100 +0000",
        committer: "A <a@e.x> 1700000100 +0000",
        message: "left",
    });
    let left_oid = commit_oid(&left_raw);
    let left_hex = hex::encode(left_oid);
    let right_raw = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[&start_hex],
        author: "A <a@e.x> 1700000110 +0000",
        committer: "A <a@e.x> 1700000110 +0000",
        message: "right",
    });
    let right_oid = commit_oid(&right_raw);
    let right_hex = hex::encode(right_oid);
    // Merge: parents = [right, left] — first parent is `right`.
    let merge_raw = build_signed_commit(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[&right_hex, &left_hex],
        author: "A <a@e.x> 1700000200 +0000",
        committer: "A <a@e.x> 1700000200 +0000",
        message: "merge",
    }, &key);
    let merge_oid = commit_oid(&merge_raw);

    // We try to claim along the second-parent side: merge -> left -> start.
    let canonical = "https://github.com/example/sample";
    let repo_id = repo_id_hash(canonical);
    let branch_hash = keccak(b"main");
    let leaf = keccak_many(&[
        HASH_DOMAIN_REPO_LEAF, &repo_id, &branch_hash,
        &start_oid, &merge_oid, &[0xa1u8;32], &[0xc1u8;32],
    ]);
    let chain_id = 31337u64;
    let contract = [0xab; 20];
    let recipient = [0xbe; 20];
    let claim_index = 0u64;
    let period_id = 7u64;
    let payout: u128 = 1;
    let root_id = [0x10; 32];
    let mut payout_be = [0u8; 32];
    payout_be[16..].copy_from_slice(&payout.to_be_bytes());
    let claim_msg = build_claim_message(chain_id, contract, root_id, period_id, recipient, claim_index, payout_be);
    let _ = right_raw;

    let witness = Witness {
        repo_id_hash: repo_id,
        branch_name_hash: branch_hash,
        start_head: start_oid,
        end_head: merge_oid,
        repo_salt: [0xa1u8; 32],
        rules_hash: [0xc1u8; 32],
        merkle_proof: vec![],
        path: vec![
            DagEntry { raw_commit: merge_raw },
            DagEntry { raw_commit: left_raw },
            DagEntry { raw_commit: start_raw },
        ],
        claimed_index: 0,
        claim_signature_pem: make_ssh_sig_pem(&key, SSH_NAMESPACE_CLAIM, &claim_msg),
        key_fingerprint_signature_pem: make_ssh_sig_pem(&key, SSH_NAMESPACE_KEY_FP, KEY_FP_MESSAGE),
        claim: ClaimParams {
            root_id,
            repo_set_root: leaf,
            period_id,
            recipient,
            claim_index,
            fixed_payout_amount_wei: payout,
            chain_id,
            contract_address: contract,
        },
    };
    let err = verify(&witness).unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("first parent") || s.contains("NotFirstParent"),
        "expected first-parent error, got: {s}");
}

#[test]
fn fails_when_claimed_commit_is_unsigned() {
    let _ = key_from_seed(0xA1);
    let unsigned = build_payload(&CommitInput {
        tree_hex: empty_tree_hex(),
        parents_hex: &[],
        author: "Alice <a@example.com> 1700000000 +0000",
        committer: "Alice <a@example.com> 1700000000 +0000",
        message: "start",
    });
    let oid = commit_oid(&unsigned);

    let witness = Witness {
        repo_id_hash: [0u8; 32],
        branch_name_hash: keccak(b"main"),
        start_head: oid,
        end_head: oid,
        repo_salt: [0u8; 32],
        rules_hash: [0u8; 32],
        merkle_proof: vec![],
        path: vec![DagEntry { raw_commit: unsigned }],
        claimed_index: 0,
        claim_signature_pem: String::new(),
        key_fingerprint_signature_pem: String::new(),
        claim: ClaimParams {
            root_id: [0u8; 32],
            repo_set_root: [0u8; 32],
            period_id: 0,
            recipient: [0u8; 20],
            claim_index: 0,
            fixed_payout_amount_wei: 0,
            chain_id: 0,
            contract_address: [0u8; 20],
        },
    };
    let err = verify(&witness).unwrap_err();
    let s = format!("{err}");
    assert!(
        s.contains("no SSH signature") || s.contains("Unsigned") || s.contains("ClaimedCommit"),
        "unexpected: {s}",
    );
}
