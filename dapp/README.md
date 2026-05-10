# zkgit dapp (scaffold)

Minimal v1 surface:

| Page         | Purpose                                                              |
| ------------ | -------------------------------------------------------------------- |
| `/`          | Vault status: balance, active period, fixed payout, paused state     |
| `/claim`     | Upload or paste a claim artifact JSON; warn on insufficient balance; submit |
| `/admin`     | Moderator: create period, add root, disable root, pause, set verifier |

The app **must not** ask the user for repo URL, commit hash, or any
witness data — see [`docs/PRIVACY.md`](../docs/PRIVACY.md).

## Stack (planned)

- Vite + React + TypeScript.
- `viem` + `wagmi` for chain interaction.
- A claim artifact is a JSON document of shape:
  ```json
  {
    "rootId":            "0x...",
    "periodId":          7,
    "recipient":         "0x...",
    "claimIndex":        0,
    "fixedPayoutAmount": "500000000000000000",
    "nullifier":         "0x...",
    "publicValues":      "0x...",
    "proof":             "0x..."
  }
  ```

This crate will land in a follow-up; for now the CLI's `claim` command can
submit artifacts directly.
