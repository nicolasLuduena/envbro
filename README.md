# envbro

An encrypted local secret vault for you and your coding agents, written in pure [Blood](https://github.com/anomalyco/blood).

Store throwaway or everyday API keys once under `<project>/<environment>` with searchable metadata (`description`, `account`, `access`, `where`), and let your agents either **look them up directly** or **run commands with them injected and masked**.

> [!NOTE]
> `envbro` uses Blood's built-in `std.crypto` (Argon2id + AES-256-GCM + linear `Secret<T>`), which is early pre-alpha and unaudited. Best suited for local dev keys and agent workflows.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/nicolasLuduena/envbro/main/install.sh | sh
```

Or build from source with [Blood](https://github.com/anomalyco/blood) (requires Clang 16+ on Linux or Xcode Command Line Tools on macOS):

```sh
blood check
blood lint
blood test
blood build envbro.main -o ./envbro
```

To teach your coding agents how to use `envbro`:

```sh
envbro skill            # print the agent SKILL.md to stdout
envbro skill install    # install to ~/.agents/skills/envbro/SKILL.md
```

## Quick start

Export your vault passphrase (the vault is created automatically on the first write):

```sh
export ENVBRO_PASSPHRASE="your-passphrase"
```

Store a key (pass `--value` or pipe it on stdin):

```sh
envbro add github/triage GITHUB_TOKEN \
  --description "triage github issues" \
  --account nicolasLuduena \
  --access "issues:write" < token.txt
```

Search stored keys by what they are for (never prints values):

```sh
envbro find github issues
envbro find --json
```

Retrieve directly or run a command with secrets injected and masked:

```sh
# 1) Direct retrieval (prints the raw value)
envbro get github/triage GITHUB_TOKEN
envbro show github/triage
envbro set github/triage .env

# 2) Inject into a command & mask any leaked values as ***
envbro run github/triage -- gh issue list
```

## Commands

| Command | What it does |
|---|---|
| `envbro find [words...] [--json]` | Search keys by project, env, key name, or metadata (never prints values) |
| `envbro list` | List stored `<project>/<env>` groups and key counts |
| `envbro add <proj>/<env> <KEY> [opts]` | Store a key (`--value`, `--description`, `--account`, `--access`, `--where`, `--force`) |
| `envbro describe <proj>/<env> <KEY> [opts]` | Update metadata on an existing key |
| `envbro register <proj>/<env> [FILE] [--force]` | Import a `.env` file (default `.env`, or `-` for stdin) |
| `envbro get <proj>/<env> <KEY>` | Print the raw value of one key |
| `envbro show <proj>/<env>` | Print all `KEY=value` pairs for a secret group |
| `envbro set <proj>/<env> [FILE] [--force]` | Write a secret group out as a `.env` file |
| `envbro rm <proj>/<env> [KEY]` | Remove a key or an entire `<proj>/<env>` group |
| `envbro run <proj>/<env> -- <cmd...>` | Run `<cmd>` with the group's keys in its env (`ENVBRO_PASSPHRASE` stripped) and output masked |
| `envbro passphrase [--new PASS]` | Re-encrypt the vault with a new passphrase (`--new` or `ENVBRO_NEW_PASSPHRASE`) |
| `envbro skill [install [DIR]]` | Print the agent `SKILL.md` to stdout, or install it to `~/.agents/skills/envbro/SKILL.md` |
| `envbro help` | Print the agent & human usage guide |

## Environment variables

- `ENVBRO_PASSPHRASE` — passphrase used to encrypt/decrypt the vault.
- `ENVBRO_VAULT` — custom vault file (`*.json`) or directory (defaults to `$XDG_DATA_HOME/envbro/vault.json` or `~/.local/share/envbro/vault.json`).
- `ENVBRO_NEW_PASSPHRASE` — new passphrase for `envbro passphrase` if `--new` is omitted.
