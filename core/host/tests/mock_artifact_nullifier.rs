//! Regression for the post-fix nullifier semantics, exercised via the
//! actual `mock-artifact` binary (the higher-level artifact path that
//! `zkgit submit` consumes).
//!
//! The library-level invariance test in
//! `lib/src/nullifier.rs::same_key_same_period_yields_same_nullifier`
//! covers the pure function. This test goes one level up and proves
//! that two artifact JSON files built with identical key/period/repo
//! inputs but DIFFERENT `--claim-index` values land the same
//! `nullifier` byte string on disk. That is what guarantees the
//! contract sees a colliding nullifier and reverts the second
//! submission with `NullifierUsed`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_scratch_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time goes forward")
        .as_nanos();
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("zkgit-mock-artifact-{tag}-{pid}-{nanos}"));
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn run_mock_artifact(claim_index: u64, out_path: &PathBuf) {
    let bin = env!("CARGO_BIN_EXE_mock-artifact");
    let status = Command::new(bin)
        .args([
            "--root-id",
            "0x1111111111111111111111111111111111111111111111111111111111111111",
            "--repo-set-root",
            "0x2222222222222222222222222222222222222222222222222222222222222222",
            "--period-id",
            "7",
            "--recipient",
            "0x3333333333333333333333333333333333333333",
            "--claim-index",
            &claim_index.to_string(),
            "--fixed-payout-wei",
            "1000000000000000000",
            "--chain-id",
            "31337",
            "--contract",
            "0x4444444444444444444444444444444444444444",
            "--hidden-key-id",
            "0x5555555555555555555555555555555555555555555555555555555555555555",
            "--repo-id-hash",
            "0x6666666666666666666666666666666666666666666666666666666666666666",
            "--proof-hex",
            "0xdeadbeef",
            "--out",
        ])
        .arg(out_path)
        .status()
        .expect("spawning mock-artifact");
    assert!(
        status.success(),
        "mock-artifact exited with non-success: {status:?}"
    );
}

fn read_nullifier(path: &PathBuf) -> String {
    let raw = fs::read_to_string(path).expect("read artifact json");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parse artifact json");
    v.get("nullifier")
        .and_then(|x| x.as_str())
        .expect("artifact has nullifier field")
        .to_string()
}

#[test]
fn artifact_nullifier_is_invariant_across_claim_index() {
    let scratch = unique_scratch_dir("nullifier");

    let out_a = scratch.join("artifact_index_0.json");
    let out_b = scratch.join("artifact_index_1.json");

    // Same key/period/repo/contract/chain — only `claim_index` differs.
    run_mock_artifact(0, &out_a);
    run_mock_artifact(1, &out_b);

    let null_a = read_nullifier(&out_a);
    let null_b = read_nullifier(&out_b);

    assert_eq!(
        null_a, null_b,
        "artifact-level nullifier must be identical when only claim_index differs \
         (got {null_a} vs {null_b})"
    );

    // Best-effort cleanup; not load-bearing for the assertion above.
    let _ = fs::remove_dir_all(&scratch);
}
