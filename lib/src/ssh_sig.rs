//! Minimal SSHSIG parser and Ed25519 verifier.
//!
//! Spec: <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig>
//!
//! V1 supports only Ed25519 (`ssh-ed25519`) and SHA-512 hashing.
//!
//! Wire format of the binary blob (after PEM unwrap):
//! ```text
//! "SSHSIG"            (6 bytes magic)
//! uint32              version
//! string              publickey  (ssh wire format)
//! string              namespace
//! string              reserved
//! string              hash_algorithm
//! string              signature  (ssh wire format)
//! ```
//! where `string` = `uint32_be length || bytes`.
//!
//! Data actually signed by Ed25519:
//! ```text
//! "SSHSIG"
//! string namespace
//! string reserved
//! string hash_algorithm
//! string H(message)
//! ```

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::constants::{
    SSH_KEY_TYPE_ED25519, SSH_SIG_HASH_ALG, SSH_SIG_MAGIC, SSH_SIG_PEM_BEGIN, SSH_SIG_PEM_END,
    SSH_SIG_VERSION,
};

#[derive(Debug, thiserror::Error)]
pub enum SshSigError {
    #[error("missing PEM markers")]
    NoPemMarkers,
    #[error("base64 decode error")]
    BadBase64,
    #[error("blob too short")]
    Short,
    #[error("bad SSHSIG magic")]
    BadMagic,
    #[error("unsupported SSHSIG version: {0}")]
    BadVersion(u32),
    #[error("unsupported key type: {0}")]
    UnsupportedKey(String),
    #[error("unsupported hash algorithm: {0}")]
    UnsupportedHash(String),
    #[error("malformed wire field: {0}")]
    Malformed(&'static str),
    #[error("invalid signature")]
    BadSignature,
}

/// Parsed SSH signature. Only Ed25519 is supported.
pub struct ParsedSshSig {
    /// Raw 32-byte Ed25519 public key.
    pub pubkey: [u8; 32],
    /// Raw 64-byte Ed25519 signature.
    pub sig: [u8; 64],
    /// Namespace string from the blob (e.g. "git" for commits,
    /// "zk-git-claim-v1" for fresh claim sigs).
    pub namespace: String,
    /// Hash algorithm, must be "sha512".
    pub hash_alg: String,
}

fn read_string<'a>(buf: &mut &'a [u8], field: &'static str) -> Result<&'a [u8], SshSigError> {
    if buf.len() < 4 { return Err(SshSigError::Malformed(field)); }
    let (len_bytes, rest) = buf.split_at(4);
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if rest.len() < len { return Err(SshSigError::Malformed(field)); }
    let (val, rest2) = rest.split_at(len);
    *buf = rest2;
    Ok(val)
}

fn read_u32(buf: &mut &[u8], field: &'static str) -> Result<u32, SshSigError> {
    if buf.len() < 4 { return Err(SshSigError::Malformed(field)); }
    let v = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    *buf = &buf[4..];
    Ok(v)
}

/// Strip PEM armor and base64-decode. Whitespace within the body (including
/// the leading single-space continuation used in Git commit headers) is
/// ignored.
pub fn pem_to_blob(pem: &str) -> Result<Vec<u8>, SshSigError> {
    let begin = pem.find(SSH_SIG_PEM_BEGIN).ok_or(SshSigError::NoPemMarkers)?;
    let after_begin = begin + SSH_SIG_PEM_BEGIN.len();
    let end = pem[after_begin..].find(SSH_SIG_PEM_END).ok_or(SshSigError::NoPemMarkers)?;
    let body = &pem[after_begin..after_begin + end];
    let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(cleaned.as_bytes()).map_err(|_| SshSigError::BadBase64)
}

/// Parse a binary SSHSIG blob.
pub fn parse_blob(blob: &[u8]) -> Result<ParsedSshSig, SshSigError> {
    if blob.len() < SSH_SIG_MAGIC.len() { return Err(SshSigError::Short); }
    let (magic, rest) = blob.split_at(SSH_SIG_MAGIC.len());
    if magic != SSH_SIG_MAGIC { return Err(SshSigError::BadMagic); }
    let mut buf = rest;
    let ver = read_u32(&mut buf, "version")?;
    if ver != SSH_SIG_VERSION { return Err(SshSigError::BadVersion(ver)); }
    let publickey = read_string(&mut buf, "publickey")?;
    let namespace = read_string(&mut buf, "namespace")?;
    let _reserved = read_string(&mut buf, "reserved")?;
    let hash_alg = read_string(&mut buf, "hash_algorithm")?;
    let signature = read_string(&mut buf, "signature")?;

    // Parse publickey: string("ssh-ed25519") string(pubkey32)
    let mut pkbuf = publickey;
    let kt = read_string(&mut pkbuf, "publickey.key_type")?;
    if kt != SSH_KEY_TYPE_ED25519.as_bytes() {
        return Err(SshSigError::UnsupportedKey(String::from_utf8_lossy(kt).to_string()));
    }
    let pk_bytes = read_string(&mut pkbuf, "publickey.bytes")?;
    if pk_bytes.len() != 32 { return Err(SshSigError::Malformed("publickey.bytes len")); }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(pk_bytes);

    // Parse signature: string("ssh-ed25519") string(sig64)
    let mut sigbuf = signature;
    let st = read_string(&mut sigbuf, "signature.key_type")?;
    if st != SSH_KEY_TYPE_ED25519.as_bytes() {
        return Err(SshSigError::UnsupportedKey(String::from_utf8_lossy(st).to_string()));
    }
    let sig_bytes = read_string(&mut sigbuf, "signature.bytes")?;
    if sig_bytes.len() != 64 { return Err(SshSigError::Malformed("signature.bytes len")); }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(sig_bytes);

    let namespace = String::from_utf8(namespace.to_vec())
        .map_err(|_| SshSigError::Malformed("namespace utf-8"))?;
    let hash_alg = String::from_utf8(hash_alg.to_vec())
        .map_err(|_| SshSigError::Malformed("hash_algorithm utf-8"))?;

    Ok(ParsedSshSig { pubkey, sig, namespace, hash_alg })
}

/// Parse + verify an SSH signature over `message` with namespace.
///
/// On success returns the 32-byte Ed25519 public key (the "hidden signing
/// pubkey").
pub fn verify_pem(pem: &str, expected_namespace: &str, message: &[u8]) -> Result<[u8; 32], SshSigError> {
    let (pk, _sig) = verify_pem_extended(pem, expected_namespace, message)?;
    Ok(pk)
}

/// Like [`verify_pem`] but also returns the raw 64-byte Ed25519 signature
/// from the SSHSIG blob. Used for the key-fingerprint derivation that
/// feeds the nullifier.
pub fn verify_pem_extended(
    pem: &str,
    expected_namespace: &str,
    message: &[u8],
) -> Result<([u8; 32], [u8; 64]), SshSigError> {
    let blob = pem_to_blob(pem)?;
    let parsed = parse_blob(&blob)?;
    if parsed.namespace != expected_namespace {
        return Err(SshSigError::Malformed("namespace mismatch"));
    }
    if parsed.hash_alg != SSH_SIG_HASH_ALG {
        return Err(SshSigError::UnsupportedHash(parsed.hash_alg));
    }
    let msg_hash = sha512(message);
    let signed = signed_data(&parsed.namespace, &parsed.hash_alg, &msg_hash);

    let vk = VerifyingKey::from_bytes(&parsed.pubkey).map_err(|_| SshSigError::BadSignature)?;
    let sig = Signature::from_bytes(&parsed.sig);
    vk.verify(&signed, &sig).map_err(|_| SshSigError::BadSignature)?;
    Ok((parsed.pubkey, parsed.sig))
}

/// Construct the bytes that an Ed25519 signer commits to.
pub fn signed_data(namespace: &str, hash_alg: &str, message_hash: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SSH_SIG_MAGIC);
    write_string(&mut out, namespace.as_bytes());
    write_string(&mut out, &[]); // reserved
    write_string(&mut out, hash_alg.as_bytes());
    write_string(&mut out, message_hash);
    out
}

fn write_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn sha512(input: &[u8]) -> [u8; 64] {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(input);
    let out = h.finalize();
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&out);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_data_layout() {
        let s = signed_data("git", "sha512", &[0u8; 64]);
        assert_eq!(&s[..6], b"SSHSIG");
        // namespace
        assert_eq!(&s[6..10], &3u32.to_be_bytes());
        assert_eq!(&s[10..13], b"git");
        // reserved
        assert_eq!(&s[13..17], &0u32.to_be_bytes());
        // hash_algorithm
        assert_eq!(&s[17..21], &6u32.to_be_bytes());
        assert_eq!(&s[21..27], b"sha512");
        // hash string
        assert_eq!(&s[27..31], &64u32.to_be_bytes());
        assert_eq!(&s[31..], &[0u8; 64]);
    }
}
