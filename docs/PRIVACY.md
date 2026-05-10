# What zkgit hides — and what it does not

## Hidden by Groth16

- **Which repo** the contributor signed in.
- **Which commit** they signed.
- **Their SSH public key.**
- **The Merkle proof / DAG path.**

## Public on-chain (visible to anyone)

- `recipient` (the wallet receiving the payout).
- `rootId`, `periodId`, `claimIndex`.
- `fixedPayoutAmount`.
- `nullifier`.
- The block timestamp / tx position (i.e. **claim timing**).

## Linkability you should be aware of

- Two claims with the same `recipient` are obviously linked.
- The `nullifier` is **unguessable to public observers** because its
  preimage includes the deterministic Ed25519 signature of `KEY_FP_MESSAGE`
  under the contributor's private key. An observer enumerating all repos
  and all commit-signing pubkeys cannot derive the nullifier without `sk`.
  This defends against the dictionary attack: previously, with the public
  key in the nullifier preimage, anyone could brute-force
  `(repo, signing_pubkey, period, claim_index)` quadruples to identify a
  claim. The fingerprint signature stays in the witness only — never
  on chain.
- Per-key rate limits still hold: Ed25519 signatures are deterministic,
  so the same `(sk, KEY_FP_MESSAGE)` always yields the same `key_id`,
  hence the same nullifier for the same `(period, claim_index)`.
- A submitter without a relayer reveals their claim-side IP.

## Threats out of scope for v1

- Front-running by relayers / mempool observers.
- Sybil resistance at the GitHub-account level — v1's identity unit is the
  signing key, and one human can hold many keys.
- Moderator dishonesty around repo-set contents — fixed by social
  audit + `setRepoRootEnabled(false)`.
- SSH agent / hardware key compromise.

## Not yet supported

- Stealth addresses for `recipient`.
- Relayer / meta-transaction support.
- Branches other than the manifest-named default branch.
- Non-Ed25519 SSH keys, GPG signatures.
- Non-GitHub remotes.
