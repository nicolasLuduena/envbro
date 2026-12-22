# Issue 5: Key Rotation & Disaster Recovery (Deferred)

## Context
**Note**: This feature is scheduled for implementation after the core MVP is complete.

**The Emergency**: A developer's laptop is stolen, or the vault passphrase/key is accidentally pasted into a public chat.
**The Consequence**: The attacker can read every entry encrypted with that key (because the old key works on old data).

You cannot "un-leak" a key. Once it's out, the **History is Compromised**.
However, we must protect the **Future**.

## Protocol 1: The "Vault Rotation" (Protecting the Future)
Use this when you want to revoke access for a specific user or group going forward.

1.  **Generate a New Key**: Create a random `VaultKey_v2`, and protect it with a new passphrase.
2.  **Re-Encrypt Head**: Take the *current* `.env` state, encrypt it with `VaultKey_v2`, and store it as new entry files.
3.  **Update the Vault**: Replace `vault.json` in one step, so that it holds the new protected key and points at the new entry files.
    *   *Effect*: The compromised user (with `VaultKey_v1`) can still read old copies of the vault, but will fail to decrypt any new ones.

## Protocol 2: The "Scorched Earth" (Mitigating the Past)
Use this when the actual secrets (API Keys) are compromised.

1.  **Rotate Provider Credentials**: Go to AWS/Stripe/etc. and revoke the leaked API keys. Issue new ones.
    *   *Note*: No software tool can do this for you automagically; this is a manual DevOps task.
2.  **Fork the Vault**:
    *   Create a *brand new* vault.
    *   Add the *new* credentials.
    *   Encrypt with a *new* `VaultKey`.
3.  **Abandon the Old Vault**: Tell the team to drop the old vault and use the new one.
    *   *Effect*: The old vault contains useless (revoked) keys. The new vault is clean and secure.

## Implementation Requirements
- [ ] Add `envbro rotate-key` command (Protocol 1).
