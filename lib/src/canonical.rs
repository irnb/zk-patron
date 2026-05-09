//! GitHub URL canonicalization.
//!
//! V1 supports GitHub repos only. The canonical form is
//! `https://github.com/{owner}/{repo}` with no trailing `.git` and lowercased
//! `owner/repo`. The repo id is `keccak(HASH_DOMAIN_REPO_ID || canonical_url)`.

use crate::{constants::HASH_DOMAIN_REPO_ID, hashing::domain_hash};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("not a GitHub url: {0}")]
    NotGitHub(String),
    #[error("malformed github url: {0}")]
    Malformed(String),
}

/// Normalize any of the common GitHub URL forms to the canonical
/// `https://github.com/{owner}/{repo}` shape.
///
/// Accepted inputs:
///
/// * `https://github.com/Owner/Repo`
/// * `https://github.com/Owner/Repo.git`
/// * `http://github.com/Owner/Repo`
/// * `git@github.com:Owner/Repo.git`
/// * `ssh://git@github.com/Owner/Repo.git`
pub fn canonicalize_github_url(input: &str) -> Result<String, CanonicalError> {
    let trimmed = input.trim().trim_end_matches('/');

    // SSH `git@github.com:owner/repo(.git)?`
    let path = if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("ssh://git@github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("github.com/") {
        rest
    } else {
        return Err(CanonicalError::NotGitHub(input.to_string()));
    };

    let path = path.trim_end_matches(".git");

    let mut parts = path.splitn(3, '/');
    let owner = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CanonicalError::Malformed(input.to_string()))?;
    let repo = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CanonicalError::Malformed(input.to_string()))?;

    // Reject any trailing path component (we only want the repo root).
    if let Some(extra) = parts.next() {
        if !extra.is_empty() {
            return Err(CanonicalError::Malformed(input.to_string()));
        }
    }

    // GitHub treats owner/repo as case-insensitive; we lowercase both.
    let owner = owner.to_ascii_lowercase();
    let repo = repo.to_ascii_lowercase();

    Ok(format!("https://github.com/{owner}/{repo}"))
}

/// Canonical repo id = `keccak(HASH_DOMAIN_REPO_ID || canonical_url_bytes)`.
pub fn repo_id_hash(canonical_url: &str) -> [u8; 32] {
    domain_hash(HASH_DOMAIN_REPO_ID, canonical_url.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_common_forms() {
        let canonical = "https://github.com/foo/bar";
        for input in [
            "https://github.com/Foo/Bar",
            "https://github.com/Foo/Bar.git",
            "https://github.com/foo/bar/",
            "git@github.com:Foo/Bar.git",
            "ssh://git@github.com/Foo/Bar.git",
            "github.com/Foo/Bar",
        ] {
            assert_eq!(canonicalize_github_url(input).unwrap(), canonical, "input: {input}");
        }
    }

    #[test]
    fn rejects_non_github() {
        assert!(matches!(
            canonicalize_github_url("https://gitlab.com/foo/bar"),
            Err(CanonicalError::NotGitHub(_)),
        ));
    }

    #[test]
    fn rejects_extra_path() {
        assert!(matches!(
            canonicalize_github_url("https://github.com/foo/bar/tree/main"),
            Err(CanonicalError::Malformed(_)),
        ));
    }

    #[test]
    fn repo_id_is_deterministic() {
        let a = repo_id_hash("https://github.com/foo/bar");
        let b = repo_id_hash("https://github.com/foo/bar");
        assert_eq!(a, b);
        let c = repo_id_hash("https://github.com/foo/baz");
        assert_ne!(a, c);
    }
}
