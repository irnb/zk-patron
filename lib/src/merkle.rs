//! Sorted-pair Keccak256 Merkle tree (the OpenZeppelin convention).
//!
//! Each internal node is `keccak(min(a,b) || max(a,b))`. The path is a list of
//! sibling hashes from leaf upward; the verifier reconstructs the root and
//! compares.

use crate::hashing::keccak_many;

/// Verify a sorted-pair Keccak Merkle proof.
pub fn verify_proof(leaf: [u8; 32], proof: &[[u8; 32]], root: [u8; 32]) -> bool {
    let mut acc = leaf;
    for sib in proof {
        acc = if acc <= *sib {
            keccak_many(&[&acc, sib])
        } else {
            keccak_many(&[sib, &acc])
        };
    }
    acc == root
}

/// Build a sorted-pair Keccak Merkle root from a list of leaves.
///
/// Empty leaf set returns `[0u8;32]`. Single leaf returns that leaf. Odd
/// layers duplicate the last node (standard convention).
pub fn build_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for chunk in layer.chunks(2) {
            let (a, b) = match chunk {
                [a, b] => (*a, *b),
                [a] => (*a, *a),
                _ => unreachable!(),
            };
            let parent = if a <= b {
                keccak_many(&[&a, &b])
            } else {
                keccak_many(&[&b, &a])
            };
            next.push(parent);
        }
        layer = next;
    }
    layer[0]
}

/// Build a Merkle proof for a leaf at `index`. Returns the sibling list from
/// leaf upward.
pub fn build_proof(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    assert!(index < leaves.len(), "index out of range");
    if leaves.len() == 1 {
        return Vec::new();
    }
    let mut proof = Vec::new();
    let mut layer = leaves.to_vec();
    let mut idx = index;
    while layer.len() > 1 {
        let sibling_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        let sib = if sibling_idx < layer.len() {
            layer[sibling_idx]
        } else {
            // Odd layer: duplicated last leaf. The sibling of the lone last
            // leaf is itself.
            layer[idx]
        };
        proof.push(sib);
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for chunk in layer.chunks(2) {
            let (a, b) = match chunk {
                [a, b] => (*a, *b),
                [a] => (*a, *a),
                _ => unreachable!(),
            };
            let parent = if a <= b {
                keccak_many(&[&a, &b])
            } else {
                keccak_many(&[&b, &a])
            };
            next.push(parent);
        }
        idx /= 2;
        layer = next;
    }
    proof
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashing::keccak;

    #[test]
    fn root_proof_roundtrip() {
        let leaves: Vec<[u8; 32]> = (0u8..7).map(|i| keccak(&[i])).collect();
        let root = build_root(&leaves);
        for (i, leaf) in leaves.iter().enumerate() {
            let proof = build_proof(&leaves, i);
            assert!(verify_proof(*leaf, &proof, root), "index {i}");
        }
    }

    #[test]
    fn single_leaf_proof_is_empty() {
        let leaf = keccak(&[42]);
        assert_eq!(build_root(&[leaf]), leaf);
        assert_eq!(build_proof(&[leaf], 0), Vec::<[u8; 32]>::new());
        assert!(verify_proof(leaf, &[], leaf));
    }

    #[test]
    fn bad_proof_fails() {
        let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| keccak(&[i])).collect();
        let root = build_root(&leaves);
        let mut proof = build_proof(&leaves, 0);
        proof[0][0] ^= 1;
        assert!(!verify_proof(leaves[0], &proof, root));
    }
}
