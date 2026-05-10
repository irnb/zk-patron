//! Protocol-wide constants.

/// Maximum number of commits in the witness DAG path. The witness must contain
/// `endHead -> ... -> claimedCommit -> ... -> startHead` and the total length
/// (inclusive) must not exceed this.
pub const MAX_DAG_PATH: usize = 256;

/// V1 only supports SSH Ed25519 signatures on Git commits.
pub const SIGNATURE_SCHEME_SSH_ED25519: u8 = 1;

/// Domain tag for the fresh claim message hashed before signing.
pub const HASH_DOMAIN_CLAIM: &[u8] = b"zk-git-claim-v1";

/// Domain tag for repo-record leaves in the `repoSetRoot` Merkle tree.
pub const HASH_DOMAIN_REPO_LEAF: &[u8] = b"zk-git-repo-record-v1";

/// Domain tag mixed into the nullifier preimage.
pub const HASH_DOMAIN_NULLIFIER: &[u8] = b"zk-git-nullifier-v1";

/// Domain tag mixed into the canonical repo id (keccak of canonical URL).
pub const HASH_DOMAIN_REPO_ID: &[u8] = b"zk-git-repo-id-v1";

/// Namespace expected on the SSH signature of a fresh claim
/// (`ssh-keygen -Y sign -n <namespace>`).
pub const SSH_NAMESPACE_CLAIM: &str = "zk-git-claim-v1";

/// Namespace expected on the SSH signature used to derive a per-key
/// fingerprint (the unguessable secret that goes into the nullifier).
pub const SSH_NAMESPACE_KEY_FP: &str = "zk-git-key-fp-v1";

/// The fixed message the contributor signs once with their SSH key to
/// produce the deterministic key-fingerprint signature. Bound to v1 so a
/// future protocol revision can rotate fingerprints without colliding.
pub const KEY_FP_MESSAGE: &[u8] = b"zk-git-key-fingerprint-v1";

/// Domain tag for deriving the 32-byte `key_id` from the raw 64-byte
/// Ed25519 key-fingerprint signature.
pub const HASH_DOMAIN_KEY_ID: &[u8] = b"zk-git-key-id-v1";

/// Namespace used by Git for commit signatures.
pub const SSH_NAMESPACE_GIT: &str = "git";

/// Hash algorithm Git uses for SSHSIG message hashing.
pub const SSH_SIG_HASH_ALG: &str = "sha512";

/// Magic preamble of the SSHSIG format.
pub const SSH_SIG_MAGIC: &[u8] = b"SSHSIG";

/// SSHSIG format version.
pub const SSH_SIG_VERSION: u32 = 1;

/// Wire identifier for Ed25519 keys / signatures.
pub const SSH_KEY_TYPE_ED25519: &str = "ssh-ed25519";

/// PEM armor markers for an SSH signature.
pub const SSH_SIG_PEM_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
pub const SSH_SIG_PEM_END: &str = "-----END SSH SIGNATURE-----";
