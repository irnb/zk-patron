//! Git commit object hashing and minimal parsing.
//!
//! Git's object id is `SHA1("commit <len>\0" || raw_commit)` for a commit. We
//! recompute this inside the guest so the witness can hand us raw commit
//! bytes and we trust nothing else.
//!
//! For SSH-signed commits we also need the "payload-without-signature": the
//! commit bytes with all `gpgsig` header lines (header + continuations)
//! removed. That payload is what the SSH signature is computed over.

use sha1::{Digest, Sha1};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GitObjError {
    #[error("malformed commit object: {0}")]
    Malformed(&'static str),
    #[error("commit has no `gpgsig` header")]
    NoSignature,
    #[error("hex decode error in {field}")]
    BadHex { field: &'static str },
}

/// Compute the Git SHA-1 object id of a commit from its raw bytes.
pub fn commit_oid(raw_commit: &[u8]) -> [u8; 20] {
    let header = format!("commit {}\0", raw_commit.len());
    let mut hasher = Sha1::new();
    hasher.update(header.as_bytes());
    hasher.update(raw_commit);
    let out = hasher.finalize();
    let mut oid = [0u8; 20];
    oid.copy_from_slice(&out);
    oid
}

/// Parsed view of a commit object. Owned strings/bytes for simplicity.
#[derive(Debug, Clone)]
pub struct ParsedCommit {
    pub tree: [u8; 20],
    pub parents: Vec<[u8; 20]>,
    /// The SSH signature PEM body (with markers and continuation spaces
    /// stripped — i.e. one contiguous PEM block).
    pub ssh_signature_pem: Option<String>,
    /// The commit bytes with the `gpgsig` header removed; this is what the
    /// signature is over.
    pub payload_without_signature: Vec<u8>,
}

/// Split off a single header line: returns `(name, value, rest)` where
/// `value` may be a multi-line value (continuation lines joined with `\n`).
///
/// Each header line ends with `\n`. Continuation lines start with a single
/// space and are appended to the previous value (with the leading space
/// stripped, joined by `\n`).
fn next_header(input: &[u8]) -> Result<Option<(&[u8], Vec<u8>, &[u8])>, GitObjError> {
    if input.is_empty() {
        return Err(GitObjError::Malformed("unexpected end of commit"));
    }
    if input[0] == b'\n' {
        // blank line: end of headers.
        return Ok(None);
    }
    let line_end = input.iter().position(|&b| b == b'\n')
        .ok_or(GitObjError::Malformed("header line missing LF"))?;
    let line = &input[..line_end];
    let mut rest = &input[line_end + 1..];
    let space = line.iter().position(|&b| b == b' ')
        .ok_or(GitObjError::Malformed("header missing name/value separator"))?;
    let name = &line[..space];
    let mut value = line[space + 1..].to_vec();

    // Consume continuation lines.
    while let Some(&b' ') = rest.first() {
        let cont_end = rest.iter().position(|&b| b == b'\n')
            .ok_or(GitObjError::Malformed("continuation line missing LF"))?;
        value.push(b'\n');
        value.extend_from_slice(&rest[1..cont_end]);
        rest = &rest[cont_end + 1..];
    }
    Ok(Some((name, value, rest)))
}

/// Parse a commit object. Extracts tree, parents, optional SSH signature,
/// and reconstructs the payload-without-signature.
pub fn parse_commit(raw: &[u8]) -> Result<ParsedCommit, GitObjError> {
    let mut tree: Option<[u8; 20]> = None;
    let mut parents: Vec<[u8; 20]> = Vec::new();
    let mut ssh_signature_pem: Option<String> = None;

    // We rebuild the payload-without-signature by re-emitting headers as we
    // walk, skipping the gpgsig header.
    let mut payload = Vec::with_capacity(raw.len());

    let mut cursor = raw;
    loop {
        let (name, value, rest) = match next_header(cursor)? {
            Some(t) => t,
            None => {
                // Blank line + body. Append the rest verbatim.
                payload.push(b'\n');
                payload.extend_from_slice(&rest_of_body(cursor));
                break;
            }
        };
        match name {
            b"tree" => {
                if value.len() != 40 {
                    return Err(GitObjError::Malformed("tree hex wrong length"));
                }
                let bytes = hex::decode(&value).map_err(|_| GitObjError::BadHex { field: "tree" })?;
                tree = Some(bytes.try_into().expect("len 20"));
                emit_header(&mut payload, name, &value);
            }
            b"parent" => {
                if value.len() != 40 {
                    return Err(GitObjError::Malformed("parent hex wrong length"));
                }
                let bytes = hex::decode(&value).map_err(|_| GitObjError::BadHex { field: "parent" })?;
                parents.push(bytes.try_into().expect("len 20"));
                emit_header(&mut payload, name, &value);
            }
            b"gpgsig" => {
                // Extract PEM body. Value is multi-line; the first line is
                // the BEGIN marker, the body lines are base64, the last is
                // END.
                let s = core::str::from_utf8(&value)
                    .map_err(|_| GitObjError::Malformed("gpgsig is not UTF-8"))?;
                ssh_signature_pem = Some(s.to_string());
                // Do NOT emit into payload.
            }
            _ => {
                emit_header(&mut payload, name, &value);
            }
        }
        cursor = rest;
    }

    let tree = tree.ok_or(GitObjError::Malformed("missing tree header"))?;
    Ok(ParsedCommit { tree, parents, ssh_signature_pem, payload_without_signature: payload })
}

fn rest_of_body(input: &[u8]) -> &[u8] {
    // `input` starts at the blank-line separator (`\n` then body).
    if !input.is_empty() && input[0] == b'\n' {
        &input[1..]
    } else {
        input
    }
}

fn emit_header(payload: &mut Vec<u8>, name: &[u8], value_joined_lines: &[u8]) {
    // Re-emit using the same continuation convention: each `\n` in the value
    // becomes `\n ` so the line continues in Git's wire format.
    payload.extend_from_slice(name);
    payload.push(b' ');
    let mut first = true;
    for chunk in value_joined_lines.split(|&b| b == b'\n') {
        if !first {
            payload.push(b'\n');
            payload.push(b' ');
        }
        payload.extend_from_slice(chunk);
        first = false;
    }
    payload.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"\
tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
parent 0123456789abcdef0123456789abcdef01234567\n\
author Alice <a@example.com> 1700000000 +0000\n\
committer Alice <a@example.com> 1700000000 +0000\n\
\n\
hello world\n";

    #[test]
    fn parses_simple_commit() {
        let parsed = parse_commit(SAMPLE).unwrap();
        assert_eq!(hex::encode(parsed.tree), "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
        assert_eq!(parsed.parents.len(), 1);
        assert!(parsed.ssh_signature_pem.is_none());
        // Payload-without-signature equals input when there's no gpgsig.
        assert_eq!(parsed.payload_without_signature, SAMPLE);
    }

    #[test]
    fn oid_is_stable() {
        // The sample is a well-formed commit, but its OID is whatever Git
        // would compute. Just check determinism.
        let a = commit_oid(SAMPLE);
        let b = commit_oid(SAMPLE);
        assert_eq!(a, b);
    }

    #[test]
    fn strips_gpgsig() {
        // Note: continuation lines must keep their leading space, so we
        // build the buffer explicitly instead of using `\<NL>` continuation.
        let mut with_sig = Vec::new();
        with_sig.extend_from_slice(b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
        with_sig.extend_from_slice(b"parent 0123456789abcdef0123456789abcdef01234567\n");
        with_sig.extend_from_slice(b"author Alice <a@example.com> 1700000000 +0000\n");
        with_sig.extend_from_slice(b"committer Alice <a@example.com> 1700000000 +0000\n");
        with_sig.extend_from_slice(b"gpgsig -----BEGIN SSH SIGNATURE-----\n");
        with_sig.extend_from_slice(b" AAAAFkZha2VTaWdGb3JUZXN0\n");
        with_sig.extend_from_slice(b" -----END SSH SIGNATURE-----\n");
        with_sig.extend_from_slice(b"\n");
        with_sig.extend_from_slice(b"hello world\n");
        let parsed = parse_commit(&with_sig).unwrap();
        assert!(parsed.ssh_signature_pem.is_some());
        assert_eq!(parsed.payload_without_signature, SAMPLE);
        let pem = parsed.ssh_signature_pem.unwrap();
        assert!(pem.contains("BEGIN SSH SIGNATURE"));
        assert!(pem.contains("END SSH SIGNATURE"));
        assert!(pem.contains("AAAA"));
    }
}
